from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from adhunt import engine
from adhunt.model import Event
from adhunt.rules import REGISTRY, all_rules, rule
from conftest import TRAP

CASES = json.loads((TRAP / "expected.json").read_text(encoding="utf-8"))["cases"]


@pytest.mark.parametrize("case", sorted(CASES))
def test_trap_case(case: str) -> None:
    report = engine.scan([TRAP / case])
    assert sorted({f.rule.id for f in report.findings}) == CASES[case]["expected"], CASES[case]["note"]


def test_every_rule_has_a_positive_case() -> None:
    covered = {r for c in CASES.values() for r in c["expected"]}
    assert covered == {r.id for r, _ in all_rules()}


def test_every_source_has_a_negative_case() -> None:
    # a near miss that must stay silent, for both the Samba and the Windows sources
    negatives = {case.split("/")[0] for case, info in CASES.items() if not info["expected"]}
    assert negatives == {"samba", "windows"}


def test_registry_rejects_duplicates_and_metadata_is_sound() -> None:
    with pytest.raises(ValueError, match="duplicate"):
        rule("ADH001", "t", "high", "T1", ("samba",), "w.", "f.")(lambda events, r: iter(()))
    assert len(REGISTRY) == len(all_rules()) == 9
    for r, _ in all_rules():
        assert r.why.endswith(".") and r.fix.endswith(".") and r.title[0].isupper()
        assert r.technique.startswith("T1") and set(r.sources) <= {"samba", "windows-evtx", "windows-json"}


def _samba(account: str, ok: bool, ip: str, t: float) -> Event:
    return Event(
        source="samba",
        time=datetime(2026, 6, 1, 9, tzinfo=UTC) + timedelta(seconds=t),
        event_id=4624 if ok else 4625,
        outcome="success" if ok else "failure",
        account=account,
        source_ip=ip,
    )


def test_spray_needs_distinct_accounts_within_the_window() -> None:
    # five accounts but spread over an hour: two separate bursts, neither reaches the threshold
    spread = [_samba(f"u{i}", False, "198.51.100.7", i * 1800) for i in range(5)]
    assert engine.check(spread).findings == []
    together = [_samba(f"u{i}", False, "198.51.100.7", i) for i in range(5)]
    found = engine.check(together).findings
    assert [f.rule.id for f in found] == ["ADH001"] and found[0].events == 5


def test_brute_force_is_per_account_and_source() -> None:
    events = [_samba("bob", False, "198.51.100.8", i) for i in range(8)]
    assert [f.rule.id for f in engine.check(events).findings] == ["ADH002"]
    # the same failures split across two sources: neither pair reaches the threshold
    split = [_samba("bob", False, "198.51.100.8" if i % 2 else "198.51.100.9", i) for i in range(8)]
    assert engine.check(split).findings == []


def test_only_skip_and_min_severity() -> None:
    events = [_samba(f"u{i}", False, "198.51.100.7", i) for i in range(6)] + [
        _samba("bob", False, "198.51.100.8", i) for i in range(10)
    ]

    def ids(**o: object) -> list[str]:
        return sorted({f.rule.id for f in engine.check(events, **o).findings})  # type: ignore[arg-type]

    assert ids() == ["ADH001", "ADH002"]
    assert ids(only={"ADH001"}) == ["ADH001"]
    assert ids(skip={"ADH001"}) == ["ADH002"]
    assert ids(min_severity="critical") == []  # both are high


def test_events_without_a_time_sort_last_and_sources_gate_rules(tmp_path: Path) -> None:
    # scan sorts by time, events without a time last; here one Windows-only rule file plus a Samba file
    (tmp_path / "a.json").write_text('{"EventID": 4624, "TargetUserName": "x"}\n', encoding="utf-8")  # no time
    (tmp_path / "log.samba").write_text(
        '{"timestamp": "2026-06-01T09:00:00+00:00", "type": "Authentication", "Authentication": {"status": "NT_STATUS_OK", "eventId": 4624, "clientAccount": "alice", "remoteAddress": "ipv4:10.6.6.50:5"}}\n',
        encoding="utf-8",
    )
    report = engine.scan([tmp_path])
    assert report.events[-1].time is None and report.sources == {"samba", "windows-json"}


def test_scan_folder_and_errors(tmp_path: Path) -> None:
    (tmp_path / "a.json").write_text(
        '{"EventID": 4662, "SubjectUserName": "attacker", "Properties": "{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}"}\n',
        encoding="utf-8",
    )
    (tmp_path / "ignore.txt").write_text("not a log\n", encoding="utf-8")
    report = engine.scan([tmp_path])
    assert [f.rule.id for f in report.findings] == ["ADH020"] and report.files == ["a.json"]


def test_scan_reports_unreadable(tmp_path: Path, monkeypatch) -> None:
    bad = tmp_path / "bad.evtx"
    bad.write_bytes(b"not really an evtx")
    report = engine.scan([bad])
    assert report.errors and "bad.evtx" in report.errors[0]
