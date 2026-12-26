"""Run the rules over the events and return the findings in a stable order.

The events are read from every file given, sorted by time (events without a time keep their file order, at the
end), and passed to each rule whose sources are present. A window of events is the unit several rules work on: a
password spray is many failures, for different accounts, from one source, close together in time.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

from adhunt.model import SEVERITIES, Event, Finding, Rule
from adhunt.rules import all_rules
from adhunt.sources import read

_FAR_FUTURE = datetime.max.replace(tzinfo=None)


@dataclass(slots=True)
class Report:
    events: list[Event] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    rules: list[Rule] = field(default_factory=list)
    files: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def sources(self) -> set[str]:
        return {e.source for e in self.events}


def load(paths: Iterable[Path]) -> tuple[list[Event], list[str], list[str]]:
    events: list[Event] = []
    files: list[str] = []
    errors: list[str] = []
    for path in paths:
        try:
            found = list(read(path))
        except Exception as exc:  # a corrupt .evtx, a file that is not a log at all
            errors.append(f"{path.name}: {str(exc).splitlines()[0][:200]}")
            continue
        events.extend(found)
        files.append(path.name)
    return events, files, errors


def _sort_key(event: Event) -> tuple[datetime, int]:
    if event.time is None:
        return (_FAR_FUTURE, event.line)
    return (event.time.replace(tzinfo=None), event.line)


def scan(
    targets: Iterable[Path], *, only: set[str] | None = None, skip: set[str] | None = None, min_severity: str = "low"
) -> Report:
    files: list[Path] = []
    for target in targets:
        if target.is_dir():
            files.extend(sorted(p for p in target.rglob("*") if p.is_file() and _auditable(p)))
        else:
            files.append(target)
    events, names, errors = load(files)
    events.sort(key=_sort_key)
    return check(events, names, errors, only=only, skip=skip, min_severity=min_severity)


def _auditable(path: Path) -> bool:
    suffix = path.suffix.lower()
    return suffix in (".evtx", ".json", ".jsonl", ".log") or path.name.startswith("log.")


def check(
    events: list[Event],
    files: list[str] | None = None,
    errors: list[str] | None = None,
    *,
    only: set[str] | None = None,
    skip: set[str] | None = None,
    min_severity: str = "low",
) -> Report:
    floor = SEVERITIES.index(min_severity)
    present = {e.source for e in events}
    report = Report(events=events, files=files or [], errors=errors or [])
    seen: set[tuple[str, str, str, str]] = set()
    for rule, detector in all_rules():
        if (only and rule.id not in only) or (skip and rule.id in skip) or SEVERITIES.index(rule.severity) > floor:
            continue
        if not (set(rule.sources) & present):
            continue  # no source this rule can read is present
        report.rules.append(rule)
        for finding in detector(events, rule):
            identity = (finding.rule.id, finding.account, finding.source_ip, finding.message)
            if identity in seen:
                continue
            seen.add(identity)
            report.findings.append(finding)
    order = {s: i for i, s in enumerate(SEVERITIES)}
    report.findings.sort(
        key=lambda f: (f.time.replace(tzinfo=None) if f.time else _FAR_FUTURE, order[f.rule.severity], f.rule.id)
    )
    return report


def windows(
    events: list[Event],
    span: timedelta,
    key: Callable[[Event], object],
    *,
    where: Callable[[Event], bool] | None = None,
) -> Iterator[list[Event]]:
    """Group the events that share ``key`` and fall within ``span`` of each other into bursts. Used by the rules
    that fire on a number of similar events close together (a spray, a flood of binds)."""
    groups: dict[object, list[Event]] = {}
    for event in events:
        if where is not None and not where(event):
            continue
        if event.time is None:
            continue
        groups.setdefault(key(event), []).append(event)
    for group in groups.values():
        group.sort(key=lambda e: e.time)  # type: ignore[arg-type,return-value]
        burst: list[Event] = []
        for event in group:
            if burst and event.time - burst[0].time > span:  # type: ignore[operator]
                yield burst
                burst = []
            burst.append(event)
        if burst:
            yield burst
