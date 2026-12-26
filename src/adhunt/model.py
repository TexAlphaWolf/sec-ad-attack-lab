"""The records the sources, the rules, the engine and the reports share.

One normalized ``Event`` is produced from each log line, whatever its origin (a Samba JSON audit line, a Windows
Security event from an .evtx file, a Windows event in the JSON form the public datasets ship). A rule reads the
normalized fields, so a detection is written once and runs on every source that carries the fields it needs.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low")

# The security event ids this project reads, by the name the rules use. Windows and Samba share the numbers.
KERBEROS_TGS = 4769  # a Kerberos service ticket was requested (kerberoasting looks here)
KERBEROS_AS = 4768  # a Kerberos authentication ticket (TGT) was requested (AS-REP roasting, spraying)
KERBEROS_PREAUTH_FAIL = 4771  # Kerberos pre-authentication failed (password spraying over Kerberos)
LOGON = 4624
LOGON_FAILED = 4625
DIRECTORY_ACCESS = 4662  # an operation was performed on a directory object (DCSync looks here)

# Kerberos ticket encryption types, as the event records them (the string the Windows event carries)
ENCTYPE_RC4 = "0x17"  # RC4-HMAC: weak, and what kerberoasting asks for so the hash can be cracked offline
ENCTYPE_AES128 = "0x11"
ENCTYPE_AES256 = "0x12"

# directory rights GUIDs that together let an account run DCSync (DS-Replication-Get-Changes and -All)
REPLICATION_GUIDS = {
    "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2": "DS-Replication-Get-Changes",
    "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2": "DS-Replication-Get-Changes-All",
    "89e95b76-444d-4c62-991a-0facbeda640c": "DS-Replication-Get-Changes-In-Filtered-Set",
}


@dataclass(slots=True)
class Event:
    """One log record, normalized. Fields that a source does not carry stay None, and a rule that needs one skips
    the event rather than guessing."""

    source: str  # "samba" | "windows-evtx" | "windows-json"
    time: datetime | None
    event_id: int | None
    provider: str = ""  # the channel or service: Security, Microsoft-Windows-Security-Auditing, LDAP, SMB...
    outcome: str = ""  # "success" | "failure" | ""
    account: str = ""  # the account the activity is about (the roasted service, the user that logged on)
    subject: str = ""  # the account that performed the activity, when it differs (the attacker for DCSync)
    host: str = ""  # the computer the event was logged on
    source_ip: str = ""  # the address the request came from
    service: str = ""  # a service principal name, or the service that handled the request
    logon_type: int | None = None
    enctype: str = ""  # Kerberos ticket encryption type, as the event records it ("0x17")
    properties: list[str] = field(default_factory=list)  # directory rights GUIDs (4662), group members...
    raw: dict[str, Any] = field(default_factory=dict)  # the fields as the source gave them, for the report
    file: str = ""  # the file the event was read from
    line: int = 0  # the record number within the file (1-based)

    @property
    def failed(self) -> bool:
        return self.outcome == "failure"


@dataclass(frozen=True, slots=True)
class Rule:
    id: str  # ADH001, ADH002...
    title: str
    severity: str
    technique: str  # the MITRE ATT&CK id, e.g. T1558.003 for kerberoasting
    sources: tuple[str, ...]  # the sources the rule can run on
    why: str
    fix: str

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"{self.id}: unknown severity {self.severity}")


@dataclass(slots=True)
class Finding:
    rule: Rule
    time: datetime | None
    account: str
    source_ip: str
    message: str
    events: int  # how many events the detection is built from (a spray is many failures)
    file: str = ""
    line: int = 0

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.rule.id, self.account, self.source_ip)


Detector = Callable[[list[Event], Rule], Iterator[Finding]]
"""A rule's function: it reads the events (already sorted by time) and yields findings."""
