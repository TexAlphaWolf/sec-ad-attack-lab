from __future__ import annotations

import json
import zipfile
from pathlib import Path

from adhunt import measure
from conftest import ROOT, TRAP

LAB_LOG = (
    '{"timestamp": "2026-06-01T09:00:%02d+00:00", "type": "Authentication", "Authentication": '
    '{"status": "%s", "eventId": %d, "clientAccount": "%s", "remoteAddress": "ipv4:198.51.100.7:40000", "serviceDescription": "LDAP"}}'
)


def _lab_run(root: Path) -> None:
    run = root / "run1"
    run.mkdir(parents=True)
    users = ["alice", "bob", "carol", "dave", "erin", "frank"]
    lines = [LAB_LOG % (i, "NT_STATUS_WRONG_PASSWORD", 4625, u) for i, u in enumerate(users)]
    lines.append(LAB_LOG % (30, "NT_STATUS_OK", 4624, "zoe"))  # a benign success: no finding expected
    (run / "log.samba").write_text("\n".join(lines) + "\n", encoding="utf-8")
    labels = {
        "labels": [
            {"technique": "T1110.003", "rule": "ADH001", "account": "", "source_ip": "198.51.100.7", "note": "spray"}
        ]
    }
    (run / "labels.json").write_text(json.dumps(labels), encoding="utf-8")


def _datasets(root: Path) -> Path:
    ds = root / "datasets" / "Demo"
    ds.mkdir(parents=True)
    (ds / "dcsync.json").write_text(
        json.dumps(
            {
                "EventID": 4662,
                "SubjectUserName": "attacker",
                "IpAddress": "198.51.100.24",
                "Properties": "{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}",
                "AccessMask": "0x100",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    listing = root / "datasets.json"
    listing.write_text(
        json.dumps(
            {
                "datasets": [
                    {
                        "name": "Demo",
                        "url": "https://example.com/demo",
                        "commit": "abc",
                        "license": "MIT",
                        "kind": "windows-json",
                        "labeled": [{"file": "dcsync.json", "rule": "ADH020", "technique": "T1003.006"}],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    return listing


def test_measure_end_to_end(tmp_path: Path) -> None:
    _lab_run(tmp_path / "lab-runs")
    listing = _datasets(tmp_path)
    data = measure.measure(listing, tmp_path / "datasets", tmp_path / "lab-runs", TRAP)
    assert data["lab"]["attacks"] == 1 and data["lab"]["detected"] == 1 and data["lab"]["false_alarms"] == 0
    assert data["trap"]["recall"] == 1.0 and data["trap"]["false_alarms"] == 0 and data["trap"]["positive"] == 9
    demo = data["datasets"]["sources"][0]
    assert demo["labeled"][0]["detected"] is True and data["datasets"]["detected"] == 1
    assert data["rules"]["total"] == 9 and data["rules"]["by_source"]["samba"] == 4
    assert measure.headline(data).startswith("lab: 1/1")
    out = tmp_path / "out"
    measure.write(data, out)
    md = (out / "measure.md").read_text(encoding="utf-8")
    assert "**1 of 1 attacks detected**, **0 false alarms**" in md and "Recall **100.0%**" in md
    assert "[Demo](https://example.com/demo/tree/abc) (MIT)" in md
    assert (out / "measure.png").stat().st_size > 10_000
    assert measure.to_markdown(json.loads((out / "measure.json").read_text(encoding="utf-8"))) == md


def test_measure_detects_a_false_alarm(tmp_path: Path) -> None:
    run = tmp_path / "lab-runs" / "r"
    run.mkdir(parents=True)
    # a spray labelled, but the log also triggers brute force (not labelled) -> a false alarm against the labels
    lines = [LAB_LOG % (i, "NT_STATUS_WRONG_PASSWORD", 4625, "bob") for i in range(10)]
    (run / "log.samba").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (run / "labels.json").write_text(
        json.dumps({"labels": [{"technique": "T", "rule": "ADH999", "account": "", "source_ip": "", "note": "x"}]}),
        encoding="utf-8",
    )
    data = measure.measure(
        tmp_path / "none.json" if False else _datasets(tmp_path), tmp_path / "datasets", tmp_path / "lab-runs", None
    )
    assert data["lab"]["detected"] == 0 and data["lab"]["false_alarms"] >= 1 and "trap" not in data


def test_extract_archives(tmp_path: Path) -> None:
    src = tmp_path / "src" / "Demo" / "datasets"
    src.mkdir(parents=True)
    archive = src / "d.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("d.json", '{"EventID": 4662}\n')
    listing = tmp_path / "list.json"
    listing.write_text(
        json.dumps({"datasets": [{"name": "Demo", "url": "u", "commit": "c", "archives": ["datasets/d.zip"]}]}),
        encoding="utf-8",
    )
    measure.extract_archives(listing, tmp_path / "src", tmp_path / "out")
    assert (tmp_path / "out" / "Demo" / "datasets" / "d" / "d.json").is_file()


def test_datasets_json_lists_pinned_commits() -> None:
    listing = json.loads((ROOT / "bench" / "datasets.json").read_text(encoding="utf-8"))["datasets"]
    assert len(listing) == 1
    for d in listing:
        assert len(d["commit"]) == 40 and d["url"].startswith("https://github.com/")


def test_measure_and_render_cli(tmp_path: Path) -> None:
    from adhunt.cli import main

    _lab_run(tmp_path / "lab-runs")
    listing = _datasets(tmp_path)
    out = tmp_path / "out"
    args = [
        "measure",
        "--list",
        str(listing),
        "--datasets",
        str(tmp_path / "datasets"),
        "--lab",
        str(tmp_path / "lab-runs"),
        "--trap",
        str(TRAP),
        "--out",
        str(out),
    ]
    assert main(args) == 0
    assert (
        main(
            [
                "render",
                str(out / "measure.json"),
                "-o",
                str(tmp_path / "again.md"),
                "--figure",
                str(tmp_path / "again.png"),
            ]
        )
        == 0
    )
    assert (tmp_path / "again.md").read_text(encoding="utf-8") == (out / "measure.md").read_text(encoding="utf-8")
    assert (tmp_path / "again.png").stat().st_size > 10_000
    assert main(["render", str(tmp_path / "none.json")]) == 2
    assert main(["measure", "--datasets", str(tmp_path / "none"), "--lab", str(tmp_path / "none")]) == 2
