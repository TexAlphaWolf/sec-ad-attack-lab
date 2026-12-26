"""Command line: adhunt hunt | rules | measure | render

Exit codes of ``hunt``: 0 no finding at or above the --fail-on severity, 1 at least one, 2 bad usage or a path
that does not exist.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from adhunt import __version__, engine, report
from adhunt.model import SEVERITIES
from adhunt.rules import all_rules


def _write(text: str, out: str | None) -> None:
    if out in (None, "-"):
        sys.stdout.write(text)
        return
    path = Path(str(out))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def _ids(text: str | None) -> set[str] | None:
    return {i.strip().upper() for i in text.split(",") if i.strip()} if text else None


def cmd_hunt(args: argparse.Namespace) -> int:
    targets = [Path(p) for p in args.path]
    missing = [str(p) for p in targets if not p.exists()]
    if missing:
        print(f"adhunt: no such file or folder: {', '.join(missing)}", file=sys.stderr)
        return 2
    known = {r.id for r, _ in all_rules()}
    for option in (args.only, args.skip):
        unknown = sorted((_ids(option) or set()) - known)
        if unknown:
            print(f"adhunt: unknown rule {', '.join(unknown)} (see adhunt rules)", file=sys.stderr)
            return 2
    result = engine.scan(targets, only=_ids(args.only), skip=_ids(args.skip), min_severity=args.min_severity)
    _write(report.render(result, args.format), args.output)
    if args.fail_on == "none":
        return 0
    floor = SEVERITIES.index(args.fail_on)
    return 1 if any(SEVERITIES.index(f.rule.severity) <= floor for f in result.findings) else 0


def cmd_rules(args: argparse.Namespace) -> int:
    _write(report.catalogue([r for r, _ in all_rules()], args.format), args.output)
    return 0


def cmd_measure(args: argparse.Namespace) -> int:
    from adhunt import measure

    datasets = Path(args.datasets)
    labs = Path(args.lab)
    if not (datasets.exists() or labs.exists()):
        print(f"adhunt: neither {datasets} nor {labs} exists", file=sys.stderr)
        return 2
    data = measure.measure(Path(args.list), datasets, labs, Path(args.trap) if args.trap else None)
    measure.write(data, Path(args.out))
    print(measure.headline(data))
    return 0


def cmd_render(args: argparse.Namespace) -> int:
    from adhunt import measure

    path = Path(args.json)
    if not path.is_file():
        print(f"adhunt: no such file: {path}", file=sys.stderr)
        return 2
    data = json.loads(path.read_text(encoding="utf-8"))
    _write(measure.to_markdown(data), args.output)
    if args.figure:
        measure.figure(data, Path(args.figure))
    return 0


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="adhunt", description="Detect Active Directory attacks in Samba AD and Windows Security logs."
    )
    p.add_argument("--version", action="version", version=f"adhunt {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    h = sub.add_parser("hunt", help="run the rules over log files or folders")
    h.add_argument("path", nargs="+", help="log files (.evtx, .json, Samba log.*) or folders")
    h.add_argument("-f", "--format", choices=report.FORMATS, default="text")
    h.add_argument("-o", "--output")
    h.add_argument("--only", help="comma-separated rule ids to run")
    h.add_argument("--skip", help="comma-separated rule ids not to run")
    h.add_argument("--min-severity", choices=SEVERITIES, default="low")
    h.add_argument(
        "--fail-on",
        choices=(*SEVERITIES, "none"),
        default="low",
        help="exit 1 when a finding has this severity or higher (default: any)",
    )
    h.set_defaults(func=cmd_hunt)

    r = sub.add_parser("rules", help="list the rules")
    r.add_argument("-f", "--format", choices=("text", "json", "markdown"), default="text")
    r.add_argument("-o", "--output")
    r.set_defaults(func=cmd_rules)

    m = sub.add_parser("measure", help="measure the rules on the lab runs and on the public datasets")
    m.add_argument("--list", default="bench/datasets.json", help="the datasets and their pinned commits")
    m.add_argument("--datasets", default="datasets", help="the folder with the downloaded datasets")
    m.add_argument("--lab", default="lab-runs", help="the folder with the lab runs (a log plus its labels.json)")
    m.add_argument("--trap", default="bench/trap")
    m.add_argument("--out", default="docs/results")
    m.set_defaults(func=cmd_measure)

    n = sub.add_parser("render", help="rebuild the measurement report from its JSON")
    n.add_argument("json")
    n.add_argument("-o", "--output")
    n.add_argument("--figure", help="also draw the figure again, to this PNG file")
    n.set_defaults(func=cmd_render)
    return p


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    code: int = args.func(args)
    return code
