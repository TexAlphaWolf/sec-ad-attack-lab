from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import pytest

from adhunt import engine

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).resolve().parent / "fixtures"
TRAP = ROOT / "bench" / "trap"


@pytest.fixture
def write(tmp_path: Path) -> Callable[[str, list[dict]], Path]:
    """write("x.json", [event, ...]) writes the events as one-per-line JSON and returns the path."""

    def put(name: str, events: list[dict]) -> Path:
        path = tmp_path / name
        path.write_text("".join(json.dumps(e) + "\n" for e in events), encoding="utf-8")
        return path

    return put


@pytest.fixture
def hunt() -> Callable[..., engine.Report]:
    def run(paths: list[Path], **options: object) -> engine.Report:
        return engine.scan(paths, **options)  # type: ignore[arg-type]

    return run
