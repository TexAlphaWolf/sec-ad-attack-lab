"""Directory replication abuse (DCSync) and related directory-access rules, from Windows 4662 events, which record
the directory rights an operation used. Samba's audit log does not record these rights, so the rule runs on the
Windows datasets."""

from __future__ import annotations

from collections.abc import Iterator

from adhunt.model import DIRECTORY_ACCESS, REPLICATION_GUIDS, Event, Finding, Rule
from adhunt.rules import rule

WINDOWS = ("windows-evtx", "windows-json")
# the account that legitimately replicates is a domain controller (its computer account, NAME$)
GET_CHANGES = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
GET_CHANGES_ALL = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"


@rule(
    "ADH020",
    "DCSync: directory replication by a non-controller",
    "critical",
    "T1003.006",
    WINDOWS,
    "An account that asks the directory for the Get-Changes replication rights is pulling password hashes the way "
    "one domain controller syncs from another. Only domain controllers should do this; from a user or a normal "
    "computer it is a credential theft of the whole domain, krbtgt included.",
    "Grant the replication rights only to domain controllers, review who holds them, and alert on 4662 with the "
    "replication GUIDs from any other account.",
)
def dcsync(events: list[Event], r: Rule) -> Iterator[Finding]:
    # gather every replication right each non-controller account used, so one actor is one finding
    seen: dict[tuple[str, str], tuple[Event, set[str], int]] = {}
    for e in events:
        if e.event_id != DIRECTORY_ACCESS:
            continue
        used = {REPLICATION_GUIDS[g] for g in e.properties if g in REPLICATION_GUIDS}
        if not used:
            continue
        actor = e.subject or e.account
        if actor.endswith("$"):
            continue  # a computer account: a domain controller replicating is normal
        key = (actor, e.source_ip)
        first, rights, count = seen.get(key, (e, set(), 0))
        seen[key] = (first, rights | used, count + 1)
    for (actor, ip), (first, rights, count) in seen.items():
        yield Finding(
            r,
            first.time,
            actor,
            ip,
            f"{actor or 'an account'} used {', '.join(sorted(rights))} from {ip or 'unknown'}",
            count,
            first.file,
            first.line,
        )
