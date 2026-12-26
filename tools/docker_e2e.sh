#!/usr/bin/env bash
# End to end for the adhunt image: the demo events and the trap set hunted, exit codes, the rule list.
set -euo pipefail
image="${1:-adhunt}"
here="$(cd "$(dirname "$0")/.." && pwd)"
run() { docker run --rm --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges --network none -v "$here/bench:/bench:ro" "$image" "$@"; }
code() { set +e; run "$@" >/tmp/adhunt-e2e.out 2>&1; local c=$?; set -e; echo "$c"; }
expect() { grep -qF -- "$2" <<<"$1" || { echo "expected '$2' in: $1"; exit 1; }; }

[ "$(run --version)" = "adhunt 1.0.0" ] || { echo "bad version"; exit 1; }
[ "$(run rules | wc -l)" = 9 ] || { echo "expected 9 rules"; exit 1; }
[ "$(code hunt /bench/trap/windows/adh020-pos.json)" = 1 ] || { echo "a finding must exit 1"; exit 1; }
expect "$(cat /tmp/adhunt-e2e.out)" "ADH020 DCSync"
[ "$(code hunt /bench/trap/windows/adh020-neg-dc.json)" = 0 ] || { echo "a clean log must exit 0"; exit 1; }
[ "$(code hunt /bench/trap --fail-on none)" = 0 ]
[ "$(code hunt /bench/missing)" = 2 ]
run hunt /bench/trap -f json -o - >/tmp/adhunt.json 2>/dev/null || true
echo "docker e2e ok"
