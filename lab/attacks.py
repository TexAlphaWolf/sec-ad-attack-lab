"""Run the lab attacks against the domain controller, with benign traffic mixed in, and write a labels file so the
measurement knows which account/source each attack used and when it ran.

Every attack here is a public technique run with impacket against the lab domain controller only, to generate the
events the detection rules are measured on. Nothing reaches a real system. Usage, inside the lab network:

    python lab/attacks.py --dc 10.6.6.10 --domain lab.local --out /logs/labels.json

The detections are then run on the domain controller's own audit log (``adhunt hunt``), and the measurement
(``adhunt measure``) compares what fired against the labels written here.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

BENIGN_USERS = ["alice", "bob", "carol", "dave"]  # ordinary accounts, correct passwords, for the false-alarm test
SPRAY_USERS = ["alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi", "ivan", "judy", "mallory", "trent"]


def run_ldap(dc: str, domain: str, user: str, password: str) -> bool:
    """One LDAP bind + a small search (a normal authenticated query, or a guess when the password is wrong)."""
    env_ok = subprocess.run(
        [sys.executable, "-c", _LDAP_PROBE, dc, domain, user, password],
        capture_output=True,
        text=True,
    )
    return env_ok.returncode == 0


_LDAP_PROBE = """
import sys
from impacket.ldap import ldap
dc, domain, user, password = sys.argv[1:5]
try:
    c = ldap.LDAPConnection('ldap://%s' % dc, 'dc=%s' % ',dc='.join(domain.split('.')), dc)
    c.login(user, password, domain)
    c.close()
except Exception:
    raise SystemExit(1)
"""


def label(events: list[dict], technique: str, rule: str, source_ip: str, account: str = "", note: str = "") -> None:
    events.append(
        {
            "technique": technique,
            "rule": rule,
            "account": account.lower(),
            "source_ip": source_ip,
            "note": note,
            "time": datetime.now(UTC).replace(microsecond=0).isoformat(),
        }
    )


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Run the lab attacks and benign traffic against the DC, and write labels.")
    p.add_argument("--dc", required=True, help="the domain controller's address")
    p.add_argument("--domain", default="lab.local")
    p.add_argument("--source-ip", default="", help="the address the DC will see these requests from (for the labels)")
    p.add_argument("--spray-password", default="Autumn2024!")
    p.add_argument("--out", default="labels.json")
    args = p.parse_args(argv)
    ip = args.source_ip
    labels: list[dict] = []

    # benign: ordinary users signing in correctly (these must raise no finding)
    for user in BENIGN_USERS:
        run_ldap(args.dc, args.domain, user, f"{user.capitalize()}!StrongP@ss99")
        time.sleep(0.2)

    # password spraying: one password against many accounts
    print("password spraying...")
    for user in SPRAY_USERS:
        run_ldap(args.dc, args.domain, user, args.spray_password)
        time.sleep(0.2)
    label(labels, "T1110.003", "ADH001", ip, note=f"{len(SPRAY_USERS)} accounts, one password")

    # brute force: many passwords against one account
    print("brute force...")
    for i in range(12):
        run_ldap(args.dc, args.domain, "bob", f"guess{i}!")
        time.sleep(0.2)
    label(labels, "T1110.001", "ADH002", ip, account="bob", note="12 passwords against bob")

    # the brute force then succeeds (a guessed password that works)
    print("guessed password...")
    for i in range(9):
        run_ldap(args.dc, args.domain, "carol", f"nope{i}!")
        time.sleep(0.2)
    run_ldap(args.dc, args.domain, "carol", "Carol!StrongP@ss99")  # the real password
    label(labels, "T1110", "ADH003", ip, account="carol", note="login after 9 failures")

    Path(args.out).write_text(json.dumps({"labels": labels}, indent=2) + "\n", encoding="utf-8")
    print(f"ran {len(labels)} labelled attacks; labels -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
