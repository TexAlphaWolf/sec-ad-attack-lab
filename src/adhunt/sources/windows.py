"""Windows Security events, from a .evtx file or from the JSON the research datasets ship.

Both carry the same fields under different names; this module maps them to one ``Event``. The fields the Kerberos
and DCSync rules need (the ticket encryption type, the pre-authentication type, the directory rights GUIDs) are
here, where Samba's own logs do not record them.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

from adhunt.model import DIRECTORY_ACCESS, KERBEROS_AS, KERBEROS_TGS, LOGON, LOGON_FAILED, Event
from adhunt.sources import account, clean_ip, enctype, parse_time

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
_GUID = re.compile(r"\{([0-9a-fA-F-]{36})\}")


def _from_fields(data: dict[str, Any], system: dict[str, Any], source: str, file: str, line: int) -> Event:
    """Build an Event from a Windows event's System and EventData fields, however they were read."""

    def get(*names: str) -> str:
        for name in names:
            value = data.get(name)
            if value not in (None, ""):
                return str(value)
        return ""

    event_id = _int(system.get("EventID"))
    status = get("Status")
    outcome = _outcome(event_id, status)
    # 4769 is about the service whose ticket was requested; 4662/4625 name the actor and the target separately
    subject = account(get("SubjectUserName"))
    target = account(get("TargetUserName"))
    guids = _GUID.findall(get("Properties") + " " + get("ObjectName") + " " + get("AccessList"))
    return Event(
        source=source,
        time=parse_time(system.get("TimeCreated") or get("UtcTime")),
        event_id=event_id,
        provider=str(system.get("Provider") or system.get("Channel") or ""),
        outcome=outcome,
        account=target or subject,
        subject=subject if subject and subject != target else "",
        host=str(system.get("Computer") or ""),
        source_ip=clean_ip(get("IpAddress")),
        service=get("ServiceName"),
        logon_type=_int(get("LogonType")) if get("LogonType") else None,
        enctype=enctype(get("TicketEncryptionType")),
        properties=[g.lower() for g in guids],
        raw={
            k: data[k]
            for k in ("TargetUserName", "ServiceName", "PreAuthType", "TicketOptions", "AccessMask", "SubjectUserName")
            if k in data
        },
        file=file,
        line=line,
    )


def _outcome(event_id: int | None, status: str) -> str:
    if event_id == LOGON_FAILED:
        return "failure"
    if event_id in (LOGON, DIRECTORY_ACCESS):
        return "success"
    if event_id in (KERBEROS_AS, KERBEROS_TGS):
        # a Kerberos ticket event: status 0x0 is success, anything else a failure (0x18 wrong password...)
        return "success" if status in ("", "0x0", "0x00000000") else "failure"
    return ""


def _int(value: Any) -> int | None:
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip():
        try:
            return int(value, 0) if value.lower().startswith("0x") else int(value)
        except ValueError:
            return None
    return None


def from_evtx_xml(xml: str, file: str, line: int) -> Event | None:
    """One Event from the XML of a single Windows event record (what python-evtx yields per record)."""
    try:
        root = ElementTree.fromstring(xml)
    except ElementTree.ParseError:
        return None
    system_el = root.find("e:System", NS)
    if system_el is None:
        return None
    system = _system(system_el)
    data = {d.attrib.get("Name", ""): (d.text or "").strip() for d in root.findall("e:EventData/e:Data", NS)}
    return _from_fields(data, system, "windows-evtx", file, line)


def read_evtx(path: Path) -> Iterator[Event]:
    import Evtx.Evtx as evtx

    name = path.name
    with evtx.Evtx(str(path)) as log:
        for number, record in enumerate(log.records(), 1):
            event = from_evtx_xml(record.xml(), name, number)
            if event is not None:
                yield event


def _system(system_el: ElementTree.Element) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for child in system_el:
        tag = child.tag.split("}")[-1]
        if tag == "TimeCreated":
            out["TimeCreated"] = child.attrib.get("SystemTime")
        elif tag == "Provider":
            out["Provider"] = child.attrib.get("Name")
        else:
            out[tag] = (child.text or "").strip()
    return out


def read_json(path: Path, text: str | None = None) -> Iterator[Event]:
    """The JSON the research datasets ship: one event per line, the EventData fields flattened to top-level keys
    (TargetUserName, ServiceName, EventID, ...), as Windows Event Forwarding and the Mordor datasets write them."""
    if text is None:
        text = path.read_text(encoding="utf-8-sig", errors="replace")
    name = path.name
    for number, raw_line in enumerate(text.splitlines(), 1):
        stripped = raw_line.strip()
        if not stripped or stripped[0] != "{":
            continue
        try:
            record = json.loads(stripped)
        except ValueError:
            continue
        if not isinstance(record, dict):
            continue
        system = {
            "EventID": record.get("EventID") or record.get("event_id"),
            "TimeCreated": record.get("TimeCreated") or record.get("@timestamp") or record.get("UtcTime"),
            "Provider": record.get("SourceName") or record.get("Channel") or record.get("source_name"),
            "Computer": record.get("Hostname") or record.get("Computer") or record.get("host"),
            "Channel": record.get("Channel"),
        }
        if system["EventID"] is None:
            continue
        yield _from_fields(record, system, "windows-json", name, number)
