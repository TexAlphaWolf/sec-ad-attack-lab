from __future__ import annotations

import json
from pathlib import Path

import pytest

from adhunt import __version__, engine, report
from adhunt.cli import main, parser
from adhunt.rules import all_rules
from conftest import ROOT, TRAP

ATTACK = [
    {
        "EventID": 4769,
        "TimeCreated": "2026-06-01T09:00:00Z",
        "TargetUserName": "svc@LAB.LOCAL",
        "ServiceName": "svc_sql",
        "TicketEncryptionType": "0x17",
        "IpAddress": "198.51.100.20",
        "Status": "0x0",
    },
    {
        "EventID": 4662,
        "TimeCreated": "2026-06-01T09:00:01Z",
        "SubjectUserName": "attacker",
        "IpAddress": "198.51.100.24",
        "Properties": "{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}",
        "AccessMask": "0x100",
    },
]


@pytest.fixture
def attack_file(tmp_path: Path) -> Path:
    path = tmp_path / "events.json"
    path.write_text("".join(json.dumps(e) + "\n" for e in ATTACK), encoding="utf-8")
    return path


def test_text_json_markdown_reports(attack_file: Path) -> None:
    rep = engine.scan([attack_file])
    text = report.to_text(rep)
    assert "HIGH     ADH010 Kerberoasting [T1558.003]" in text and "CRITICAL ADH020" in text
    assert text.rstrip().endswith("9 rules: 2 findings (1 critical, 1 high)")
    data = json.loads(report.to_json(rep))
    assert data["summary"]["findings"] == 2 and data["summary"]["sources"] == ["windows-json"]
    assert {f["rule"] for f in data["findings"]} == {"ADH010", "ADH020"}
    md = report.to_markdown(rep)
    assert "**2 findings** (1 critical, 1 high)" in md and "| ADH010 Kerberoasting | T1558.003 |" in md
    assert report.render(rep, "json") == report.to_json(rep) and report.render(rep, "markdown") == md


def test_report_with_errors(tmp_path: Path) -> None:
    (tmp_path / "bad.evtx").write_bytes(b"nope")
    rep = engine.scan([tmp_path / "bad.evtx"])
    assert "error:" in report.to_text(rep) and "Errors:" in report.to_markdown(rep)


def test_rule_catalogue_matches_docs() -> None:
    rules = [r for r, _ in all_rules()]
    assert report.catalogue(rules).splitlines()[0].startswith("ADH001")
    assert json.loads(report.catalogue(rules, "json"))[0]["technique"] == "T1110.003"
    md = report.catalogue(rules, "markdown")
    assert (ROOT / "docs" / "rules.md").read_text(encoding="utf-8") == md, (
        "run: adhunt rules -f markdown -o docs/rules.md"
    )


def test_hunt_command_exit_codes(attack_file: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["hunt", str(attack_file)]) == 1
    assert "ADH010 Kerberoasting" in capsys.readouterr().out
    assert main(["hunt", str(attack_file), "--fail-on", "none"]) == 0
    assert main(["hunt", str(attack_file), "--fail-on", "critical", "--skip", "ADH020"]) == 0
    capsys.readouterr()
    assert main(["hunt", str(attack_file), "--only", "ADH010", "-f", "json"]) == 1
    assert json.loads(capsys.readouterr().out)["summary"]["findings"] == 1
    assert main(["hunt", str(attack_file), "--min-severity", "critical"]) == 1  # ADH020 critical


def test_hunt_usage_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["hunt", str(tmp_path / "missing.json")]) == 2
    assert main(["hunt", str(tmp_path), "--only", "ADH999"]) == 2
    assert "unknown rule ADH999" in capsys.readouterr().err
    with pytest.raises(SystemExit):
        parser().parse_args(["--version"])
    assert __version__ in capsys.readouterr().out


def test_hunt_several_paths_and_folder(tmp_path: Path) -> None:
    folder = tmp_path / "logs"
    folder.mkdir()
    (folder / "a.json").write_text(json.dumps(ATTACK[1]) + "\n", encoding="utf-8")
    assert main(["hunt", str(folder), "--fail-on", "none"]) == 0


def test_rules_and_render_commands(tmp_path: Path) -> None:
    assert main(["rules", "-o", str(tmp_path / "r.txt")]) == 0
    assert (tmp_path / "r.txt").read_text(encoding="utf-8").count("\n") == 9
    assert main(["rules", "-f", "json", "-o", str(tmp_path / "r.json")]) == 0
    assert len(json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))) == 9


def test_trap_folder_is_committed_and_valid() -> None:
    cases = json.loads((TRAP / "expected.json").read_text(encoding="utf-8"))["cases"]
    for case in cases:
        assert (TRAP / case).is_file()
