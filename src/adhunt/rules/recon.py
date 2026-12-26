"""Rules for credential guessing and reconnaissance, from authentication events. These run on any source that
records logon successes and failures: the Samba lab and the Windows datasets alike."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import timedelta

from adhunt.engine import windows
from adhunt.model import LOGON, LOGON_FAILED, Event, Finding, Rule
from adhunt.rules import rule

AUTH = ("samba", "windows-evtx", "windows-json")
SPRAY_ACCOUNTS = 5  # distinct accounts failing from one source, within the window, to call it spraying
SPRAY_WINDOW = timedelta(minutes=15)
BRUTE_FAILURES = 8  # failures for one account from one source, within the window
BRUTE_WINDOW = timedelta(minutes=10)


def _failures(events: list[Event]) -> list[Event]:
    return [e for e in events if e.event_id == LOGON_FAILED or (e.failed and e.event_id in (None, LOGON_FAILED))]


@rule(
    "ADH001",
    "Password spraying",
    "high",
    "T1110.003",
    AUTH,
    "A single source failing to log in as many different accounts in a short time is one password tried against a "
    "whole directory: the way an attacker finds a weak account without locking any of them out.",
    "Enforce a strong password policy and lockout, alert on this pattern, and require MFA for remote access.",
)
def password_spray(events: list[Event], r: Rule) -> Iterator[Finding]:
    for burst in windows(_failures(events), SPRAY_WINDOW, key=lambda e: e.source_ip, where=lambda e: bool(e.source_ip)):
        accounts = {e.account for e in burst if e.account}
        if len(accounts) >= SPRAY_ACCOUNTS:
            first = burst[0]
            shown = ", ".join(sorted(accounts)[:6]) + ("..." if len(accounts) > 6 else "")
            yield Finding(
                r,
                first.time,
                "",
                first.source_ip,
                f"{len(accounts)} accounts failed from {first.source_ip} in {_span(burst)} ({shown})",
                len(burst),
                first.file,
                first.line,
            )


@rule(
    "ADH002",
    "Brute force against one account",
    "high",
    "T1110.001",
    AUTH,
    "Many failed logins for one account from one source is a password being guessed against that account.",
    "Enable account lockout, alert on repeated failures, and require MFA; review whether the account is exposed.",
)
def brute_force(events: list[Event], r: Rule) -> Iterator[Finding]:
    for burst in windows(
        _failures(events), BRUTE_WINDOW, key=lambda e: (e.account, e.source_ip), where=lambda e: bool(e.account)
    ):
        if len(burst) >= BRUTE_FAILURES:
            first = burst[0]
            yield Finding(
                r,
                first.time,
                first.account,
                first.source_ip,
                f"{len(burst)} failed logins for {first.account} from {first.source_ip or 'unknown'} in {_span(burst)}",
                len(burst),
                first.file,
                first.line,
            )


@rule(
    "ADH003",
    "Successful login after many failures",
    "critical",
    "T1110",
    AUTH,
    "A login that succeeds right after a run of failures for the same account, from the same source, is a guess "
    "that worked: the account's password has very likely been found.",
    "Treat the account as compromised: reset its password, check what it did next, and review how it was exposed.",
)
def guessed_then_in(events: list[Event], r: Rule) -> Iterator[Finding]:
    by_pair: dict[tuple[str, str], list[Event]] = {}
    for e in events:
        if e.account and e.source_ip and e.event_id in (LOGON, LOGON_FAILED):
            by_pair.setdefault((e.account, e.source_ip), []).append(e)
    for (acct, ip), group in by_pair.items():
        group = [e for e in group if e.time is not None]
        group.sort(key=lambda e: e.time)  # type: ignore[arg-type,return-value]
        run = 0
        for e in group:
            if e.event_id == LOGON_FAILED:
                run += 1
            else:
                if run >= BRUTE_FAILURES:
                    yield Finding(
                        r, e.time, acct, ip, f"{acct} logged in from {ip} after {run} failures", run + 1, e.file, e.line
                    )
                run = 0


@rule(
    "ADH004",
    "Brute force against one account from many sources",
    "high",
    "T1110.001",
    AUTH,
    "Failed logins for one account coming from several different sources at once are a password guessed from a "
    "botnet or a set of proxies, spread out so that no single source stands out.",
    "Alert on failures for one account from an unusual number of sources, enforce lockout, and require MFA.",
)
def distributed_brute(events: list[Event], r: Rule) -> Iterator[Finding]:
    by_account: dict[str, list[Event]] = {}
    for e in _failures(events):
        if e.account and e.source_ip:
            by_account.setdefault(e.account, []).append(e)
    for acct, group in by_account.items():
        for burst in windows(group, BRUTE_WINDOW, key=lambda e: acct):
            sources = {e.source_ip for e in burst}
            if len(sources) >= 3 and len(burst) >= BRUTE_FAILURES:
                first = burst[0]
                yield Finding(
                    r,
                    first.time,
                    acct,
                    "",
                    f"{len(burst)} failed logins for {acct} from {len(sources)} sources in {_span(burst)}",
                    len(burst),
                    first.file,
                    first.line,
                )


def _span(burst: list[Event]) -> str:
    if len(burst) < 2 or burst[0].time is None or burst[-1].time is None:
        return "a moment"
    seconds = int((burst[-1].time - burst[0].time).total_seconds())
    if seconds < 90:
        return f"{seconds} s"
    return f"{seconds // 60} min"
