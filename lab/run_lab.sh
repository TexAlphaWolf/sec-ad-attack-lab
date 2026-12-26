#!/usr/bin/env bash
# One lab run, inside the lab container: provision the domain controller, run the attacks and the benign traffic
# against it, and write the run (the domain controller's audit log plus the labels) to /out/<run>/. The detections
# are run afterwards, outside, by `adhunt hunt` / `adhunt measure`.
set -euo pipefail

REALM="${REALM:-LAB.LOCAL}"
RUN="${RUN:-run1}"
OUT="/out/${RUN}"
mkdir -p "$OUT"

/lab/provision.sh "$REALM" "${ADMINPASS:-Passw0rd!Lab2026}"
: > /var/log/samba/log.samba  # the run starts from an empty audit log

python3 /lab/attacks.py --dc 127.0.0.1 --domain "${REALM,,}" --source-ip "${ATTACKER_IP:-10.6.6.66}" --out "$OUT/labels.json"

cp /var/log/samba/log.samba "$OUT/dc-audit.log"
echo "== findings on this run =="
adhunt hunt "$OUT/dc-audit.log" || true
echo "== wrote $OUT =="
