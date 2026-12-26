"""The rule registry. Each rule is a detector function that reads the events and yields findings; ``rule``
registers it with its metadata (severity, the ATT&CK technique, the sources it runs on, why it matters, the fix).
"""

from __future__ import annotations

from collections.abc import Callable

from adhunt.model import Detector, Rule

REGISTRY: list[tuple[Rule, Detector]] = []


def rule(
    id: str,
    title: str,
    severity: str,
    technique: str,
    sources: tuple[str, ...],
    why: str,
    fix: str,
) -> Callable[[Detector], Detector]:
    def register(function: Detector) -> Detector:
        if any(r.id == id for r, _ in REGISTRY):
            raise ValueError(f"duplicate rule id {id}")
        REGISTRY.append((Rule(id, title, severity, technique, sources, why, fix), function))
        return function

    return register


def all_rules() -> list[tuple[Rule, Detector]]:
    from adhunt.rules import kerberos, recon, replication  # noqa: F401 - importing registers the rules

    return sorted(REGISTRY, key=lambda pair: pair[0].id)
