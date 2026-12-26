"""Kerberos abuse rules, from Windows Kerberos events (4768/4769/4771). These need the ticket encryption type and
the pre-authentication type, which a Windows domain controller records and Samba's own audit log does not, so they
run on the Windows datasets, not on the lab's Samba logs."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import timedelta

from adhunt.engine import windows
from adhunt.model import ENCTYPE_RC4, KERBEROS_AS, KERBEROS_PREAUTH_FAIL, KERBEROS_TGS, Event, Finding, Rule
from adhunt.rules import rule

WINDOWS = ("windows-evtx", "windows-json")
# a service ticket for a machine account (NAME$) or for krbtgt is normal; roasting targets a user service account
SERVICE_ACCOUNTS_IGNORED = ("krbtgt",)


def _is_user_service(service: str) -> bool:
    name = service.split("/", 1)[0].strip().lower()
    return bool(name) and name not in SERVICE_ACCOUNTS_IGNORED and not name.endswith("$")


@rule(
    "ADH010",
    "Kerberoasting",
    "high",
    "T1558.003",
    WINDOWS,
    "A service ticket requested for a user service account with RC4 encryption lets the requester crack the "
    "account's password offline: RC4 is asked for precisely because the resulting hash is weak. One account can "
    "harvest tickets for every service in the domain.",
    "Give service accounts (group) managed accounts with long random passwords, disable RC4 on the domain, and "
    "alert on 4769 with RC4 for non-machine accounts.",
)
def kerberoasting(events: list[Event], r: Rule) -> Iterator[Finding]:
    for e in events:
        if (
            e.event_id == KERBEROS_TGS
            and e.enctype == ENCTYPE_RC4
            and e.outcome != "failure"
            and _is_user_service(e.service)
        ):
            yield Finding(
                r,
                e.time,
                e.service,
                e.source_ip,
                f"RC4 service ticket for {e.service} requested by {e.account or 'a user'} from {e.source_ip or 'unknown'}",
                1,
                e.file,
                e.line,
            )


@rule(
    "ADH011",
    "Many service tickets requested at once",
    "medium",
    "T1558.003",
    WINDOWS,
    "A single source requesting service tickets for many different services in a short time is harvesting tickets "
    "to crack, even when each ticket uses AES: the volume, not the encryption, gives it away.",
    "Alert on a source that requests tickets for an unusual number of distinct services in a short window.",
)
def ticket_harvest(events: list[Event], r: Rule) -> Iterator[Finding]:
    tgs = [e for e in events if e.event_id == KERBEROS_TGS and e.outcome != "failure" and _is_user_service(e.service)]
    for burst in windows(
        tgs,
        timedelta(minutes=10),
        key=lambda e: e.source_ip or e.account,
        where=lambda e: bool(e.source_ip or e.account),
    ):
        services = {e.service for e in burst}
        if len(services) >= 5:
            first = burst[0]
            who = first.source_ip or first.account or "one source"
            yield Finding(
                r,
                first.time,
                "",
                first.source_ip,
                f"{len(services)} distinct service tickets requested by {who}",
                len(burst),
                first.file,
                first.line,
            )


@rule(
    "ADH012",
    "AS-REP roasting",
    "high",
    "T1558.004",
    WINDOWS,
    "A ticket-granting ticket issued without pre-authentication (PreAuthType 0) hands out material that can be "
    "cracked offline for the account's password. It works against any account set not to require pre-authentication.",
    "Require Kerberos pre-authentication on every account (remove DONT_REQ_PREAUTH), and alert on 4768 with "
    "pre-auth type 0.",
)
def asrep_roasting(events: list[Event], r: Rule) -> Iterator[Finding]:
    for e in events:
        if e.event_id != KERBEROS_AS or e.outcome == "failure":
            continue
        preauth = str(e.raw.get("PreAuthType", "")).strip()
        if preauth in ("0", "0x0"):
            yield Finding(
                r,
                e.time,
                e.account,
                e.source_ip,
                f"TGT for {e.account or 'a user'} issued without pre-authentication from {e.source_ip or 'unknown'}",
                1,
                e.file,
                e.line,
            )


@rule(
    "ADH013",
    "Password spraying over Kerberos",
    "high",
    "T1110.003",
    WINDOWS,
    "Kerberos authentication failing for many accounts from one source is a password being sprayed over Kerberos "
    "(failed ticket requests, 4768, and pre-authentication failures, 4771) instead of over NTLM, where failures "
    "(4625) would be watched.",
    "Watch 4768/4771 failures as closely as 4625, enforce lockout, and require MFA for remote access.",
)
def kerberos_spray(events: list[Event], r: Rule) -> Iterator[Finding]:
    fails = [
        e
        for e in events
        if e.event_id == KERBEROS_PREAUTH_FAIL or (e.event_id == KERBEROS_AS and e.outcome == "failure")
    ]
    for burst in windows(fails, timedelta(minutes=15), key=lambda e: e.source_ip, where=lambda e: bool(e.source_ip)):
        accounts = {e.account for e in burst if e.account}
        if len(accounts) >= 5:
            first = burst[0]
            yield Finding(
                r,
                first.time,
                "",
                first.source_ip,
                f"{len(accounts)} accounts failed Kerberos pre-auth from {first.source_ip}",
                len(burst),
                first.file,
                first.line,
            )
