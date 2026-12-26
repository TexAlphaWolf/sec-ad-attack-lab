# Contributing

Thank you for taking the time to help.

## Setup

```bash
python -m venv .venv
. .venv/bin/activate            # Windows: .venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

## Before opening a pull request

```bash
ruff check .
ruff format --check .
mypy
pytest --cov
```

All four must pass; CI runs the same on Python 3.11 to 3.14, on Linux and Windows, builds the lab container and
provisions a Samba domain controller in it to check the detections fire, runs the rules against the pinned dataset,
and runs the Docker image end to end.

## A new rule

1. Write it in `src/adhunt/rules/` with the `@rule` decorator: an id that follows the series (ADH0xx), a severity,
   the MITRE ATT&CK technique, the sources it runs on, why it matters and the fix. A rule reads normalized events
   and yields findings; a field a source does not carry is empty, so skip the event rather than guess.
2. Add a positive case (events that must produce it) and a negative case (a near miss that must not) to
   `bench/trap/`, in the real log format, and list them in `bench/trap/expected.json`
   (`python bench/make_trap.py bench/trap` regenerates the set).
3. If the attack can be generated against the Samba lab, add it to `lab/attacks.py` with a label.
4. Regenerate the rule list: `adhunt rules -f markdown -o docs/rules.md` (a test compares it).

## Commit messages

Short imperative subject line in English ("Add a rule for Kerberos delegation abuse"), with a body when the reason
is not obvious.
