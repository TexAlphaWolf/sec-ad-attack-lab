#!/usr/bin/env bash
# Provision a Samba Active Directory domain controller for the lab and seed it with accounts, including the usual
# misconfigurations the attacks target. Runs on a plain Linux host (as root) or inside the lab container. It writes
# the domain controller's config and database under the standard Samba locations and starts the DC.
#
# The accounts and their weak passwords exist only inside this throwaway lab domain (lab.local). Usage:
#   sudo lab/provision.sh [REALM] [ADMIN_PASSWORD]
set -euo pipefail

REALM="${1:-LAB.LOCAL}"
DOMAIN="${REALM%%.*}"
ADMINPASS="${2:-Passw0rd!Lab2026}"
# Samba's Python bindings may be built for a different python than the default one; pick the one that has them
SAMBA_PY="$(for p in python3 python3.12 python3.11 python3.13; do command -v "$p" >/dev/null 2>&1 && "$p" -c 'import samba, ldb' 2>/dev/null && echo "$p" && break; done)"
: "${SAMBA_PY:?samba python bindings not found; install samba and python3-samba}"
TOOL="$SAMBA_PY $(command -v samba-tool)"

echo "== provisioning $REALM with $SAMBA_PY =="
rm -f /etc/samba/smb.conf
# posix:eadb stores the NT ACLs (and other extended attributes) in a TDB database instead of as real filesystem
# xattrs, so provisioning works on a filesystem that does not support security xattrs — as in a Docker container,
# where setting the sysvol ACLs would otherwise fail with ACCESS_DENIED.
EADB="/var/lib/samba/eadb.tdb"
$TOOL domain provision --use-rfc2307 --realm="$REALM" --domain="$DOMAIN" \
    --server-role=dc --dns-backend=SAMBA_INTERNAL --adminpass="$ADMINPASS" \
    --option="posix:eadb=$EADB"

# turn on the JSON audit logging the detections read, keep the eadb option for the running server, and log to file
python3 - "$EADB" <<'PY'
import re
import sys
conf = "/etc/samba/smb.conf"
lines = [ln for ln in open(conf).read().splitlines() if not re.match(r"\s*(log level|posix:eadb)\s*=", ln)]
audit = (
    "\tlog level = 1 auth_audit:3 auth_json_audit:3 dsdb_audit:3 dsdb_json_audit:3\n"
    "\tlogging = file\n"
    f"\tposix:eadb = {sys.argv[1]}"
)
out = []
for ln in lines:
    out.append(ln)
    if ln.strip() == "[global]":
        out.append(audit)
open(conf, "w").write("\n".join(out) + "\n")
PY
cp /var/lib/samba/private/krb5.conf /etc/krb5.conf

echo "== starting the domain controller =="
pkill -9 samba 2>/dev/null || true
sleep 1
samba -D
for _ in $(seq 1 30); do
    grep -q 88 /proc/net/tcp 2>/dev/null && break
    sleep 1
done

echo "== seeding accounts =="
st() { $TOOL "$@"; }
# ordinary users (strong passwords): the benign traffic and the targets of spraying
for u in alice bob carol dave erin frank grace heidi ivan judy mallory trent; do
    st user create "$u" "${u^}!StrongP@ss99" >/dev/null
    st user setexpiry "$u" --noexpiry >/dev/null
done
# a service account with a service principal name and a weak password: kerberoastable
st user create svc_sql 'Summer2024' >/dev/null
st user setexpiry svc_sql --noexpiry >/dev/null
st spn add MSSQLSvc/db01."${REALM,,}":1433 svc_sql >/dev/null
# an account that does not require Kerberos pre-authentication: AS-REP roastable
st user create svc_web 'Autumn2024' >/dev/null
st user setexpiry svc_web --noexpiry >/dev/null
$SAMBA_PY - <<PY
import ldb
from samba.samdb import SamDB
from samba.auth import system_session
from samba.param import LoadParm
lp = LoadParm(); lp.load("/etc/samba/smb.conf")
db = SamDB("/var/lib/samba/private/sam.ldb", session_info=system_session(), lp=lp)
res = db.search(base=db.domain_dn(), expression="(sAMAccountName=svc_web)", attrs=["userAccountControl"])
uac = int(res[0]["userAccountControl"][0]) | 0x400000  # DONT_REQ_PREAUTH
m = ldb.Message(); m.dn = res[0].dn
m["userAccountControl"] = ldb.MessageElement(str(uac), ldb.FLAG_MOD_REPLACE, "userAccountControl")
db.modify(m)
print("svc_web set DONT_REQ_PREAUTH")
PY
echo "== lab ready: $(st user list | grep -vcE '^(Administrator|Guest|krbtgt|dns)') accounts =="
