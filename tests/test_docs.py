"""Every number the README quotes comes from docs/results/measure.json, and the committed measure.md is exactly
what `adhunt render` makes of it."""

from __future__ import annotations

import json
import re
from pathlib import Path

from adhunt import measure
from adhunt.rules import all_rules
from conftest import ROOT

RESULTS = ROOT / "docs" / "results"
M = json.loads((RESULTS / "measure.json").read_text(encoding="utf-8"))


def flat(path: Path) -> str:
    return re.sub(r"\s+", " ", path.read_text(encoding="utf-8"))


README = flat(ROOT / "README.md")
METHOD = flat(ROOT / "docs" / "method.md")


def test_measure_md_is_rendered_from_the_json() -> None:
    assert (RESULTS / "measure.md").read_text(encoding="utf-8") == measure.to_markdown(M)
    assert (RESULTS / "measure.png").stat().st_size > 20_000


def test_version_and_rule_counts() -> None:
    assert M["adhunt"] == "1.0.0"
    rules = [r for r, _ in all_rules()]
    assert M["rules"]["total"] == len(rules) == 9
    assert "**9 rules**" in README
    assert M["rules"]["by_source"]["samba"] == 4


def test_lab_numbers() -> None:
    lab = M["lab"]
    assert (lab["detected"], lab["attacks"], lab["false_alarms"]) == (3, 3, 0)
    assert f"**{lab['detected']} of {lab['attacks']} attacks detected**" in README
    assert "**0 false\n  alarms**" in (ROOT / "README.md").read_text(encoding="utf-8") or "**0 false alarms**" in README


def test_trap_numbers() -> None:
    trap = M["trap"]
    assert (trap["found"], trap["positive"], trap["false_alarms"], trap["negative"]) == (9, 9, 0, 10)
    assert f"recall 100% ({trap['found']}/{trap['positive']})" in README
    assert f"{trap['negative']} near misses" in README
    # every rule has a positive trap case
    assert trap["positive"] >= 1 and trap["recall"] == 1.0


def test_dataset_numbers() -> None:
    ds = M["datasets"]
    assert ds["labeled_attacks"] == 2 and ds["detected"] == 2
    source = ds["sources"][0]
    assert source["name"] == "EVTX-ATTACK-SAMPLES" and len(source["commit"]) == 40
    labelled = {item["file"]: item["detected"] for item in source["labeled"]}
    assert labelled == {"CA_DCSync_4662.evtx": True, "kerberos_pwd_spray_4771.evtx": True}
    assert "`CA_DCSync_4662.evtx`" in README and "`kerberos_pwd_spray_4771.evtx`" in README


def test_machine_recorded() -> None:
    machine = (RESULTS / "machine.txt").read_text(encoding="utf-8")
    assert "i7-12700H" in machine and "32 GB" in machine


def test_kerberoasting_note_consistent() -> None:
    assert "AES" in METHOD and "RC4" in METHOD
    assert "AES tickets, which the Kerberoasting rule correctly does not flag" in README
