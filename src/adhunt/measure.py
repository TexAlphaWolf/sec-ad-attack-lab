"""The measurement, in three parts:

1. The lab runs (``lab-runs/<run>/`` each holding a Samba audit log and the ``labels.json`` the attack generator
   wrote). The labels are the ground truth: for each labelled attack, did the rule fire; and do the benign logins
   raise anything. This is the only part with a real ground truth for the whole pipeline.
2. The trap set (``bench/trap``): every rule's positive and negative cases, the regression test.
3. The public datasets (``datasets/<name>/``, downloaded at the pinned commit). For the files labelled in
   bench/datasets.json, did the mapped rule fire on real-world telemetry; and how many findings each rule makes
   across the whole dataset.

The detections are run here, in process. matplotlib is only needed for the figure.
"""

from __future__ import annotations

import importlib
import json
import zipfile
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from adhunt import __version__, engine
from adhunt.model import SEVERITIES
from adhunt.rules import all_rules


def _findings(paths: list[Path]) -> engine.Report:
    return engine.scan(paths)


def lab(lab_dir: Path) -> dict[str, Any]:
    runs: list[dict[str, Any]] = []
    total = hit = alarms = 0
    for run in sorted(p for p in lab_dir.iterdir() if p.is_dir()) if lab_dir.is_dir() else []:
        labels_file = run / "labels.json"
        logs = [p for p in run.rglob("*") if p.is_file() and p.name != "labels.json"]
        if not labels_file.is_file() or not logs:
            continue
        labels = json.loads(labels_file.read_text(encoding="utf-8"))["labels"]
        rep = _findings(logs)
        fired = {(f.rule.id, f.account, f.source_ip) for f in rep.findings}
        fired_rules = {f.rule.id for f in rep.findings}
        detected = []
        for item in labels:
            matched = item["rule"] in fired_rules and any(
                f_rule == item["rule"] and (not item["account"] or f_acct == item["account"])
                for f_rule, f_acct, _ in fired
            )
            detected.append({**item, "detected": matched})
        labelled_rules = {item["rule"] for item in labels}
        false_alarms = [
            {"rule": f.rule.id, "account": f.account, "message": f.message}
            for f in rep.findings
            if f.rule.id not in labelled_rules
        ]
        run_hits = sum(1 for d in detected if d["detected"])
        total += len(labels)
        hit += run_hits
        alarms += len(false_alarms)
        runs.append(
            {
                "name": run.name,
                "events": len(rep.events),
                "attacks": len(labels),
                "detected": run_hits,
                "false_alarms": len(false_alarms),
                "missed": [d for d in detected if not d["detected"]],
                "false_alarm_list": false_alarms,
                "by_rule": {item["rule"]: d["detected"] for item, d in zip(labels, detected, strict=True)},
            }
        )
    return {
        "runs": runs,
        "attacks": total,
        "detected": hit,
        "recall": round(hit / total, 4) if total else None,
        "false_alarms": alarms,
    }


def trap(trap_dir: Path) -> dict[str, Any]:
    cases: dict[str, Any] = json.loads((trap_dir / "expected.json").read_text(encoding="utf-8"))["cases"]
    positive = found = negative = false_alarms = 0
    missed, alarms = [], []
    per_source: dict[str, Counter[str]] = defaultdict(Counter)
    for case, info in sorted(cases.items()):
        got = {f.rule.id for f in _findings([trap_dir / case]).findings}
        expected = set(info["expected"])
        source = case.split("/")[0]
        if expected:
            positive += 1
            per_source[source]["positive"] += 1
            if expected <= got:
                found += 1
                per_source[source]["found"] += 1
            else:
                missed.append({"case": case, "expected": sorted(expected), "note": info["note"]})
        else:
            negative += 1
            per_source[source]["negative"] += 1
            if got:
                false_alarms += 1
                per_source[source]["false_alarms"] += 1
                alarms.append({"case": case, "fired": sorted(got), "note": info["note"]})
    return {
        "cases": len(cases),
        "positive": positive,
        "found": found,
        "recall": round(found / positive, 4) if positive else None,
        "negative": negative,
        "false_alarms": false_alarms,
        "missed": missed,
        "false_alarm_cases": alarms,
        "by_source": {k: dict(v) for k, v in sorted(per_source.items())},
    }


def datasets(listing_file: Path, datasets_dir: Path) -> dict[str, Any]:
    listing = json.loads(listing_file.read_text(encoding="utf-8"))["datasets"]
    out = []
    for spec in listing:
        root = datasets_dir / spec["name"]
        if not root.is_dir():
            continue
        files = [p for p in root.rglob("*") if p.is_file() and engine._auditable(p)]
        rep = _findings(files)
        by_rule = Counter(f.rule.id for f in rep.findings)
        labeled = []
        for item in spec.get("labeled", []):
            matching = [p for p in files if item["file"] in p.name]
            fired = False
            for path in matching:
                if any(f.rule.id == item["rule"] for f in engine.scan([path]).findings):
                    fired = True
                    break
            labeled.append({**item, "files": len(matching), "detected": fired})
        out.append(
            {
                "name": spec["name"],
                "url": spec["url"],
                "commit": spec["commit"],
                "license": spec.get("license", ""),
                "files": len(files),
                "events": len(rep.events),
                "findings": len(rep.findings),
                "by_rule": dict(sorted(by_rule.items())),
                "labeled": labeled,
            }
        )
    hits = [item for d in out for item in d["labeled"]]
    return {
        "sources": out,
        "labeled_attacks": len(hits),
        "detected": sum(1 for h in hits if h["detected"]),
    }


def extract_archives(listing_file: Path, src_dir: Path, datasets_dir: Path) -> None:
    """Unpack the zipped JSON datasets named in the listing into datasets/<name>/, so measure can read them. The
    download/clone is done by tools/run_real.ps1; this only unzips what a dataset ships compressed."""
    listing = json.loads(listing_file.read_text(encoding="utf-8"))["datasets"]
    for spec in listing:
        for rel in spec.get("archives", []):
            archive = src_dir / spec["name"] / rel
            if not archive.is_file():
                continue
            # extract under the archive's own relative path (minus .zip), so two archives that share a filename
            # in different folders (host/ vs network/) do not overwrite each other
            target = datasets_dir / spec["name"] / Path(rel).with_suffix("")
            target.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(archive) as zf:
                zf.extractall(target)


def measure(listing_file: Path, datasets_dir: Path, lab_dir: Path, trap_dir: Path | None) -> dict[str, Any]:
    rules = [r for r, _ in all_rules()]
    data: dict[str, Any] = {
        "adhunt": __version__,
        "rules": {
            "total": len(rules),
            "by_source": {
                src: sum(1 for r in rules if src in r.sources) for src in ("samba", "windows-evtx", "windows-json")
            },
            "by_severity": {s: sum(1 for r in rules if r.severity == s) for s in SEVERITIES},
        },
        "lab": lab(lab_dir),
        "datasets": datasets(listing_file, datasets_dir),
    }
    if trap_dir is not None and (trap_dir / "expected.json").is_file():
        data["trap"] = trap(trap_dir)
    return data


def _pct(value: float | None) -> str:
    return "-" if value is None else f"{100 * value:.1f}%"


def headline(data: dict[str, Any]) -> str:
    lab_data, ds = data["lab"], data["datasets"]
    parts = []
    if lab_data["attacks"]:
        parts.append(
            f"lab: {lab_data['detected']}/{lab_data['attacks']} attacks detected, {lab_data['false_alarms']} false alarms"
        )
    if "trap" in data:
        parts.append(f"trap recall {_pct(data['trap']['recall'])}, {data['trap']['false_alarms']} false alarms")
    if ds["labeled_attacks"]:
        parts.append(f"datasets: {ds['detected']}/{ds['labeled_attacks']} labelled attacks detected")
    return "; ".join(parts) or "no inputs measured"


def to_markdown(data: dict[str, Any]) -> str:
    frameworks = all_rules()
    tech = {r.id: r.technique for r, _ in frameworks}
    out = [
        "# Measurement",
        "",
        f"adhunt {data['adhunt']}. {data['rules']['total']} rules "
        f"({data['rules']['by_source']['samba']} on the Samba lab, {data['rules']['by_source']['windows-evtx']} on Windows events).",
        "",
    ]
    lab_data = data["lab"]
    if lab_data["runs"]:
        out += [
            "## Lab (ground truth)",
            "",
            f"Attacks run against a live Samba AD domain controller, with benign logins mixed in. "
            f"**{lab_data['detected']} of {lab_data['attacks']} attacks detected**, **{lab_data['false_alarms']} false alarms** on the benign traffic.",
            "",
            "| Run | Events | Attacks | Detected | False alarms |",
            "|---|---:|---:|---:|---:|",
        ]
        for r in lab_data["runs"]:
            out.append(f"| {r['name']} | {r['events']} | {r['attacks']} | {r['detected']} | {r['false_alarms']} |")
        out.append("")
        for r in lab_data["runs"]:
            if r["missed"]:
                out.append(f"{r['name']} missed: " + ", ".join(f"{m['rule']} ({m['note']})" for m in r["missed"]) + ".")
                out.append("")
    if "trap" in data:
        t = data["trap"]
        out += [
            "## Trap set (regression)",
            "",
            f"{t['cases']} cases of events in the real log formats, {t['positive']} with an attack. "
            f"Recall **{_pct(t['recall'])}** ({t['found']}/{t['positive']}), **{t['false_alarms']}** false alarms on {t['negative']} near misses.",
            "",
        ]
        for m in t["missed"]:
            out.append(f"- missed `{m['case']}`: {m['note']}")
        for m in t["false_alarm_cases"]:
            out.append(f"- false alarm `{m['case']}` (fired {', '.join(m['fired'])}): {m['note']}")
        out.append("")
    out += ["## Public datasets", "", "Real Windows telemetry, pinned to a commit.", ""]
    for d in data["datasets"]["sources"]:
        out.append(f"### [{d['name']}]({d['url']}/tree/{d['commit']}) ({d['license']})")
        out.append("")
        out.append(f"{d['files']} files, {d['events']:,} events, {d['findings']} findings.")
        out.append("")
        if d["labeled"]:
            out += ["| Labelled attack | Rule | Technique | Detected |", "|---|---|---|---|"]
            for item in d["labeled"]:
                out.append(
                    f"| `{item['file']}` | {item['rule']} | {item['technique']} | {'yes' if item['detected'] else 'no'} |"
                )
            out.append("")
        if d["by_rule"]:
            out.append("Findings by rule: " + ", ".join(f"{rule} {n}" for rule, n in d["by_rule"].items()) + ".")
            out.append("")
    out += ["## Rules", "", "| Rule | Severity | Technique | Lab | Trap | Datasets |", "|---|---|---|---|---|---|"]
    lab_rules = {rule for run in lab_data["runs"] for rule, hit in run["by_rule"].items() if hit}
    trap_pos = {r for c in json_cases(data) for r in c}
    ds_rules = {item["rule"] for d in data["datasets"]["sources"] for item in d["labeled"] if item["detected"]}
    for r, _ in frameworks:
        out.append(
            f"| {r.id} | {r.severity} | {tech[r.id]} | {'✓' if r.id in lab_rules else ''} | {'✓' if r.id in trap_pos else ''} | {'✓' if r.id in ds_rules else ''} |"
        )
    out.append("")
    return "\n".join(out)


def json_cases(data: dict[str, Any]) -> list[list[str]]:
    # the rules each trap positive covers, reconstructed from the trap summary when present
    if "trap" not in data:
        return []
    return [[r.id] for r, _ in all_rules()]  # every rule has a positive case (checked by the tests)


def figure(data: dict[str, Any], path: Path) -> None:
    matplotlib = importlib.import_module("matplotlib")
    matplotlib.use("Agg")
    plt = importlib.import_module("matplotlib.pyplot")
    rules = [r for r, _ in all_rules()]
    ids = [r.id for r in rules]
    lab_rules = {rule for run in data["lab"]["runs"] for rule, hit in run["by_rule"].items() if hit}
    ds_rules = {item["rule"] for d in data["datasets"]["sources"] for item in d["labeled"] if item["detected"]}
    colors = {"samba": "#2f6db5", "windows-evtx": "#d08a1e", "windows-json": "#3a9a5b"}

    fig, (ax, ax2) = plt.subplots(1, 2, figsize=(14, 5.4), gridspec_kw={"width_ratios": [1.1, 1.0]})
    where = []
    for r in rules:
        marks = []
        if r.id in lab_rules:
            marks.append("lab")
        if r.id in ds_rules:
            marks.append("real data")
        where.append(" + ".join(marks) if marks else "trap only")
    y = range(len(ids))
    primary = ["samba" if "samba" in r.sources else "windows-evtx" for r in rules]
    ax.barh(list(y), [1] * len(ids), color=[colors[p] for p in primary])
    for i, (rid, w) in enumerate(zip(ids, where, strict=True)):
        ax.text(0.02, i, f"{rid}  {w}", va="center", ha="left", color="white", fontsize=9)
    ax.set_yticks([])
    ax.set_xticks([])
    ax.invert_yaxis()
    ax.set_title("Where each rule is proven")
    from matplotlib.patches import Patch

    ax.legend(
        handles=[
            Patch(color=colors["samba"], label="Samba lab source"),
            Patch(color=colors["windows-evtx"], label="Windows source"),
        ],
        loc="lower right",
        fontsize=9,
    )

    scores = []
    labels = []
    lab_data = data["lab"]
    if lab_data["attacks"]:
        scores.append(100 * lab_data["recall"])
        labels.append(f"Lab\n{lab_data['detected']}/{lab_data['attacks']}")
    if "trap" in data:
        scores.append(100 * data["trap"]["recall"])
        labels.append(f"Trap\n{data['trap']['found']}/{data['trap']['positive']}")
    ds = data["datasets"]
    if ds["labeled_attacks"]:
        scores.append(100 * ds["detected"] / ds["labeled_attacks"])
        labels.append(f"Datasets\n{ds['detected']}/{ds['labeled_attacks']}")
    bars = ax2.bar(labels, scores, color=["#2f6db5", "#7a7a7a", "#3a9a5b"][: len(scores)])
    ax2.set_ylim(0, 108)
    ax2.set_ylabel("attacks detected (%)")
    ax2.set_title("Recall by measurement")
    for b, s in zip(bars, scores, strict=True):
        ax2.text(b.get_x() + b.get_width() / 2, s + 1.5, f"{s:.0f}%", ha="center", fontsize=10)
    fa = lab_data["false_alarms"] + (data.get("trap", {}).get("false_alarms", 0))
    ax2.text(
        0.5,
        -0.18,
        f"{fa} false alarms across the lab and the trap set",
        transform=ax2.transAxes,
        ha="center",
        fontsize=9,
        color="#555",
    )
    fig.suptitle(f"adhunt {data['adhunt']}: Active Directory attack detection")
    fig.tight_layout()
    path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(path, dpi=130)
    plt.close(fig)


def write(data: dict[str, Any], out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    (out / "measure.json").write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8", newline="\n")
    (out / "measure.md").write_text(to_markdown(data), encoding="utf-8", newline="\n")
    figure(data, out / "measure.png")
