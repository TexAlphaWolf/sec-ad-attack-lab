from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from adhunt import sources
from adhunt.sources import account, clean_ip, enctype, parse_time, windows
from conftest import FIXTURES

SAMBA_LINE = (
    '  {"timestamp": "2026-06-01T09:00:00.100000+00:00", "type": "Authentication", "Authentication": '
    '{"eventId": 4625, "logonType": 3, "status": "NT_STATUS_WRONG_PASSWORD", "localAddress": "ipv4:10.6.6.10:389", '
    '"remoteAddress": "ipv4:198.51.100.7:40000", "serviceDescription": "LDAP", "clientAccount": "LAB\\\\Bob", "becameAccount": null}}'
)


def test_helpers() -> None:
    assert clean_ip("ipv4:10.0.0.1:445") == "10.0.0.1"
    assert clean_ip("::ffff:172.16.66.19") == "172.16.66.19"
    assert clean_ip("-") == "" and clean_ip(None) == "" and clean_ip("fe80::1") == "fe80::1"
    assert (
        enctype("0x00000017") == "0x17" and enctype("0x17") == "0x17" and enctype("") == "" and enctype("rc4") == "rc4"
    )
    assert account("user@LAB.LOCAL") == "user" and account("LAB\\Bob") == "bob" and account("DC01$") == "dc01$"
    assert account("-") == "" and account(None) == ""
    assert parse_time("2026-06-01 09:00:00.1+00:00") == datetime(2026, 6, 1, 9, 0, 0, 100000, tzinfo=UTC)
    assert parse_time("2026-06-01T09:00:00Z").tzinfo is not None  # type: ignore[union-attr]
    assert parse_time("not a time") is None and parse_time(None) is None


def test_samba_line_normalizes(tmp_path: Path) -> None:
    path = tmp_path / "log.samba"
    path.write_text("header line, not json\n" + SAMBA_LINE + "\n", encoding="utf-8")
    (e,) = list(sources.read(path))
    assert e.source == "samba" and e.event_id == 4625 and e.outcome == "failure" and e.failed
    assert e.account == "bob" and e.source_ip == "198.51.100.7" and e.service == "LDAP"
    assert e.time == datetime(2026, 6, 1, 9, 0, 0, 100000, tzinfo=UTC)


def test_samba_success_and_kdc(tmp_path: Path) -> None:
    lines = [
        '{"timestamp": "2026-06-01T09:00:01+00:00", "type": "Authentication", "Authentication": {"status": "NT_STATUS_OK", "eventId": 4624, "localAddress": "ipv4:10.6.6.10:88", "remoteAddress": "ipv4:10.6.6.50:5", "clientAccount": "alice"}}',
        '{"timestamp": "2026-06-01T09:00:02+00:00", "type": "KDC Authorization", "KDC Authorization": {"status": "NT_STATUS_NO_SUCH_USER", "remoteAddress": "ipv4:198.51.100.9:5", "authType": "TGS-REQ with Ticket-Granting Ticket"}}',
        "not json at all",
        '{"type": "Authentication"}',  # no inner object: skipped
    ]
    path = tmp_path / "audit.log"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    events = list(sources.read(path))
    assert [e.event_id for e in events] == [4624, None]
    assert events[0].outcome == "success" and events[0].service == "Kerberos"  # port 88 -> Kerberos
    assert events[1].provider == "Kerberos" and events[1].outcome == "failure"


def test_windows_json(write) -> None:
    events = [
        {
            "EventID": 4769,
            "@timestamp": "2026-06-01T09:00:00Z",
            "TargetUserName": "svc@LAB.LOCAL",
            "ServiceName": "svc_sql",
            "TicketEncryptionType": "0x17",
            "IpAddress": "::ffff:198.51.100.20",
            "Status": "0x0",
            "Hostname": "DC01",
        },
        {
            "EventID": 4662,
            "TimeCreated": "2026-06-01T09:00:01Z",
            "SubjectUserName": "attacker",
            "Properties": "{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}",
            "AccessMask": "0x100",
        },
        {"no_event_id": 1},  # skipped
        "not a dict",
    ]
    path = write("events.json", [e for e in events if isinstance(e, dict)])
    found = list(sources.read(path))
    tgs, diracc = found
    assert tgs.source == "windows-json" and tgs.event_id == 4769 and tgs.enctype == "0x17"
    assert (
        tgs.account == "svc"
        and tgs.service == "svc_sql"
        and tgs.source_ip == "198.51.100.20"
        and tgs.outcome == "success"
    )
    assert diracc.event_id == 4662 and diracc.subject == "attacker"
    assert "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2" in diracc.properties


def test_windows_evtx_xml_mapping() -> None:
    xml = (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
        '<Provider Name="Microsoft-Windows-Security-Auditing"></Provider><EventID Qualifiers="">4769</EventID>'
        '<TimeCreated SystemTime="2021-12-12 17:57:52.277094+00:00"></TimeCreated><Channel>Security</Channel>'
        "<Computer>DC01.lab.local</Computer></System><EventData>"
        '<Data Name="TargetUserName">lgrove@LAB.LOCAL</Data><Data Name="ServiceName">svc_sql</Data>'
        '<Data Name="TicketEncryptionType">0x00000017</Data><Data Name="IpAddress">::ffff:172.16.66.19</Data>'
        '<Data Name="Status">0x0</Data></EventData></Event>'
    )
    e = windows.from_evtx_xml(xml, "x.evtx", 3)
    assert e is not None
    assert e.event_id == 4769 and e.enctype == "0x17" and e.account == "lgrove" and e.service == "svc_sql"
    assert (
        e.source_ip == "172.16.66.19"
        and e.host == "DC01.lab.local"
        and e.provider == "Microsoft-Windows-Security-Auditing"
    )
    assert e.time is not None and e.time.year == 2021
    assert windows.from_evtx_xml("<broken", "x", 1) is None
    assert windows.from_evtx_xml("<Other></Other>", "x", 1) is None


def test_read_real_lab_fixture() -> None:
    events = list(sources.read(FIXTURES / "lab-run.log"))
    assert len(events) > 30 and all(e.source == "samba" for e in events)
    assert any(e.failed for e in events) and any(e.outcome == "success" for e in events)


def test_unknown_file_is_read_as_windows_json(tmp_path: Path) -> None:
    # a file that is neither evtx nor Samba-shaped is tried as Windows JSON (and simply yields nothing here)
    path = tmp_path / "notes.txt"
    path.write_text("just some text\n", encoding="utf-8")
    assert list(sources.read(path)) == []
