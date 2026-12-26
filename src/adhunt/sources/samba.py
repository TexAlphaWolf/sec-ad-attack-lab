"""The JSON audit lines a Samba AD domain controller writes.

With ``log level = ... auth_json_audit:3 dsdb_json_audit:3`` and ``logging = file`` set, Samba writes one JSON
object per authentication and per authorization, mixed into its text logs. Each line has a ``type`` and a nested
object of that name. An ``Authentication`` carries the account, the outcome, the service (LDAP, SMB, Kerberos)
and the address, which is what the spraying, brute-force and reconnaissance rules read.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from adhunt.model import LOGON, LOGON_FAILED, Event
from adhunt.sources import account, clean_ip, parse_time

SERVICE_PORTS = {"389": "LDAP", "636": "LDAP", "3268": "LDAP", "3269": "LDAP", "445": "SMB", "88": "Kerberos"}


def _service(auth: dict[str, Any]) -> str:
    described = auth.get("serviceDescription")
    if isinstance(described, str) and described:
        return described
    local = clean_ip_port(auth.get("localAddress"))
    return SERVICE_PORTS.get(local, "")


def clean_ip_port(value: Any) -> str:
    """The port of a Samba address string ("ipv4:127.0.0.1:389" -> "389")."""
    if not isinstance(value, str) or ":" not in value:
        return ""
    return value.rsplit(":", 1)[1]


def _authentication(auth: dict[str, Any], file: str, line: int) -> Event:
    status = str(auth.get("status") or "")
    ok = status == "NT_STATUS_OK"
    event_id = LOGON if ok else LOGON_FAILED
    name = auth.get("clientAccount") or auth.get("becameAccount")
    return Event(
        source="samba",
        time=parse_time(auth.get("timestamp")),
        event_id=auth.get("eventId") if isinstance(auth.get("eventId"), int) else event_id,
        provider=_service(auth),
        outcome="success" if ok else "failure",
        account=account(name if isinstance(name, str) else None),
        host=str(auth.get("logonServer") or ""),
        source_ip=clean_ip(auth.get("remoteAddress") if isinstance(auth.get("remoteAddress"), str) else None),
        service=_service(auth),
        logon_type=auth.get("logonType") if isinstance(auth.get("logonType"), int) else None,
        raw={
            "status": status,
            "authDescription": auth.get("authDescription"),
            "serviceDescription": auth.get("serviceDescription"),
        },
        file=file,
        line=line,
    )


def _kdc(entry: dict[str, Any], file: str, line: int) -> Event:
    return Event(
        source="samba",
        time=parse_time(entry.get("authTime") or entry.get("timestamp")),
        event_id=None,
        provider="Kerberos",
        outcome="success" if str(entry.get("status")) == "NT_STATUS_OK" else "failure",
        account=account(entry.get("account") if isinstance(entry.get("account"), str) else None),
        host=str(entry.get("logonServer") or ""),
        source_ip=clean_ip(entry.get("remoteAddress") if isinstance(entry.get("remoteAddress"), str) else None),
        service=str(entry.get("authType") or ""),
        raw={"status": entry.get("status"), "authType": entry.get("authType")},
        file=file,
        line=line,
    )


def read_json(path: Path, text: str | None = None) -> Iterator[Event]:
    if text is None:
        text = path.read_text(encoding="utf-8-sig", errors="replace")
    name = path.name
    for number, raw_line in enumerate(text.splitlines(), 1):
        start = raw_line.find("{")
        if start < 0:
            continue
        try:
            record = json.loads(raw_line[start:])
        except ValueError:
            continue
        if not isinstance(record, dict):
            continue
        kind = record.get("type")
        if kind == "Authentication" and isinstance(record.get("Authentication"), dict):
            yield _authentication(dict(record["Authentication"], timestamp=record.get("timestamp")), name, number)
        elif kind == "KDC Authorization" and isinstance(record.get("KDC Authorization"), dict):
            yield _kdc(dict(record["KDC Authorization"], timestamp=record.get("timestamp")), name, number)
