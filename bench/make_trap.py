"""Generate bench/trap: for every rule a positive case (the events it must detect) and a negative case (a near
miss it must not), as small event files in the exact formats the sources read — Samba JSON audit lines and the
flat Windows event JSON the datasets ship. bench/trap/expected.json lists the rules each case must produce.

These are synthetic events written in the real log format, with reserved example addresses and made-up accounts;
they are the regression test for the rules, the way a unit test is written, not a capture of any real system.
Usage: python bench/make_trap.py bench/trap
"""

from __future__ import annotations

import json
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

BASE = datetime(2026, 6, 1, 9, 0, 0, tzinfo=UTC)
cases: dict[str, dict] = {}


def at(seconds: float) -> datetime:
    return BASE + timedelta(seconds=seconds)


# --- event builders, matching the source normalizers -----------------------------------------------------------


def samba_auth(account: str, ok: bool, ip: str, when: datetime, service: str = "LDAP") -> dict:
    status = "NT_STATUS_OK" if ok else "NT_STATUS_WRONG_PASSWORD"
    port = {"LDAP": "389", "SMB": "445", "Kerberos": "88"}.get(service, "389")
    inner = {
        "version": {"major": 1, "minor": 3},
        "eventId": 4624 if ok else 4625,
        "logonType": 3,
        "status": status,
        "localAddress": f"ipv4:10.6.6.10:{port}",
        "remoteAddress": f"ipv4:{ip}:40000",
        "serviceDescription": service,
        "authDescription": "NTLMSSP",
        "clientAccount": account,
        "becameAccount": account if ok else None,
    }
    return {"timestamp": when.isoformat(), "type": "Authentication", "Authentication": inner}


def win(event_id: int, when: datetime, **fields: object) -> dict:
    record = {"EventID": event_id, "TimeCreated": when.isoformat(), "Computer": "DC01.lab.local", "Channel": "Security"}
    record.update({k: v for k, v in fields.items() if v is not None})
    return record


def put(rel: str, events: list[dict], expected: list[str], note: str) -> None:
    rel.rsplit("/", 1)[-1].rsplit(".", 1)[0]
    cases[rel] = {"expected": sorted(expected), "note": note}
    (OUT / rel).parent.mkdir(parents=True, exist_ok=True)
    (OUT / rel).write_text("".join(json.dumps(e) + "\n" for e in events), encoding="utf-8", newline="\n")


# --- Samba cases (credential guessing) --------------------------------------------------------------------------


def build_samba() -> None:
    spray = [
        samba_auth(u, False, "198.51.100.7", at(i))
        for i, u in enumerate(["alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi", "ivan", "judy"])
    ]
    put("samba/adh001-pos.log", spray, ["ADH001"], "10 accounts, one source: password spraying")
    put(
        "samba/adh001-neg.log",
        [samba_auth(u, False, "198.51.100.7", at(i)) for i, u in enumerate(["alice", "bob", "carol"])],
        [],
        "only 3 accounts fail: below the spraying threshold",
    )

    brute = [samba_auth("bob", False, "198.51.100.8", at(i)) for i in range(10)]
    put("samba/adh002-pos.log", brute, ["ADH002"], "10 failures for one account: brute force")
    put(
        "samba/adh002-neg.log",
        [samba_auth("bob", False, "198.51.100.8", at(i)) for i in range(4)],
        [],
        "4 failures: below the brute-force threshold",
    )

    guessed = [samba_auth("carol", False, "198.51.100.9", at(i)) for i in range(9)] + [
        samba_auth("carol", True, "198.51.100.9", at(10))
    ]
    put(
        "samba/adh003-pos.log",
        guessed,
        ["ADH002", "ADH003"],
        "9 failures then a success for one account: guessed password (also brute force)",
    )
    put(
        "samba/adh003-neg.log",
        [samba_auth("carol", False, "198.51.100.9", at(i)) for i in range(3)]
        + [samba_auth("carol", True, "198.51.100.9", at(4))],
        [],
        "a success after only 3 failures: an ordinary mistyped password",
    )

    dist = [
        samba_auth("admin", False, ip, at(i))
        for i, ip in enumerate(
            [
                "198.51.100.11",
                "198.51.100.12",
                "198.51.100.13",
                "198.51.100.11",
                "198.51.100.12",
                "198.51.100.13",
                "198.51.100.11",
                "198.51.100.12",
                "198.51.100.13",
            ]
        )
    ]
    put("samba/adh004-pos.log", dist, ["ADH004"], "9 failures for one account from 3 sources: distributed brute force")

    put(
        "samba/benign.log",
        [
            samba_auth(u, True, "10.6.6.50", at(i))
            for i, u in enumerate(["alice", "bob", "carol", "dave", "erin", "frank"])
        ],
        [],
        "six ordinary successful logins: no finding",
    )


# --- Windows cases (Kerberos and replication) -------------------------------------------------------------------


def build_windows() -> None:
    put(
        "windows/adh010-pos.json",
        [
            win(
                4769,
                at(0),
                TargetUserName="attacker@LAB.LOCAL",
                ServiceName="svc_sql",
                TicketEncryptionType="0x17",
                TicketOptions="0x40810000",
                IpAddress="198.51.100.20",
                Status="0x0",
            )
        ],
        ["ADH010"],
        "RC4 service ticket for a user service account: kerberoasting",
    )
    put(
        "windows/adh010-neg-aes.json",
        [
            win(
                4769,
                at(0),
                TargetUserName="user@LAB.LOCAL",
                ServiceName="svc_sql",
                TicketEncryptionType="0x12",
                IpAddress="10.6.6.50",
                Status="0x0",
            )
        ],
        [],
        "an AES service ticket: the normal case, not roasting",
    )
    put(
        "windows/adh010-neg-machine.json",
        [
            win(
                4769,
                at(0),
                TargetUserName="user@LAB.LOCAL",
                ServiceName="DC01$",
                TicketEncryptionType="0x17",
                IpAddress="10.6.6.50",
                Status="0x0",
            )
        ],
        [],
        "an RC4 ticket for a machine account: normal computer-to-computer traffic",
    )

    harvest = [
        win(
            4769,
            at(i),
            TargetUserName="attacker@LAB.LOCAL",
            ServiceName=f"svc_{n}",
            TicketEncryptionType="0x12",
            IpAddress="198.51.100.21",
            Status="0x0",
        )
        for i, n in enumerate(["sql", "http", "cifs", "ldap", "mssql", "ftp"])
    ]
    put(
        "windows/adh011-pos.json",
        harvest,
        ["ADH011"],
        "six distinct service tickets from one source: ticket harvesting even with AES",
    )

    put(
        "windows/adh012-pos.json",
        [
            win(
                4768,
                at(0),
                TargetUserName="svc_web",
                ServiceName="krbtgt",
                PreAuthType="0",
                TicketEncryptionType="0x17",
                IpAddress="198.51.100.22",
                Status="0x0",
            )
        ],
        ["ADH012"],
        "a TGT issued without pre-authentication: AS-REP roasting",
    )
    put(
        "windows/adh012-neg.json",
        [
            win(
                4768,
                at(0),
                TargetUserName="alice",
                ServiceName="krbtgt",
                PreAuthType="2",
                TicketEncryptionType="0x12",
                IpAddress="10.6.6.50",
                Status="0x0",
            )
        ],
        [],
        "a normal TGT with pre-authentication",
    )

    kspray = [
        win(
            4768,
            at(i),
            TargetUserName=u,
            ServiceName="krbtgt",
            TicketEncryptionType="0xffffffff",
            IpAddress="198.51.100.23",
            Status="0x6",
        )
        for i, u in enumerate(["alice", "bob", "carol", "dave", "erin", "frank"])
    ]
    put(
        "windows/adh013-pos.json",
        [
            *kspray,
            win(
                4768,
                at(10),
                TargetUserName="normal",
                ServiceName="krbtgt",
                PreAuthType="2",
                IpAddress="10.6.6.50",
                Status="0x0",
            ),
        ],
        ["ADH013"],
        "six accounts fail Kerberos pre-auth from one source, with one benign success: Kerberos spraying",
    )
    put(
        "windows/adh013-neg.json",
        [
            win(
                4768,
                at(i),
                TargetUserName=u,
                ServiceName="krbtgt",
                TicketEncryptionType="0xffffffff",
                IpAddress="198.51.100.23",
                Status="0x6",
            )
            for i, u in enumerate(["alice", "bob"])
        ],
        [],
        "two accounts fail: below the spraying threshold",
    )

    put(
        "windows/adh020-pos.json",
        [
            win(
                4662,
                at(0),
                SubjectUserName="attacker",
                IpAddress="198.51.100.24",
                AccessMask="0x100",
                Properties="%%7688\n{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}\n{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}",
            )
        ],
        ["ADH020"],
        "a user account using the directory replication rights: DCSync",
    )
    put(
        "windows/adh020-neg-dc.json",
        [
            win(
                4662,
                at(0),
                SubjectUserName="DC02$",
                IpAddress="10.6.6.11",
                AccessMask="0x100",
                Properties="{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}",
            )
        ],
        [],
        "a domain controller replicating: normal",
    )
    put(
        "windows/adh020-neg-other.json",
        [
            win(
                4662,
                at(0),
                SubjectUserName="alice",
                IpAddress="10.6.6.50",
                AccessMask="0x20",
                Properties="{19195a5b-6da0-11d0-afd3-00c04fd930c9}",
            )
        ],
        [],
        "a non-replication directory read: not DCSync",
    )


if __name__ == "__main__":
    OUT = Path(sys.argv[1] if len(sys.argv) > 1 else "bench/trap")
    import shutil

    if OUT.exists():
        shutil.rmtree(OUT)
    build_samba()
    build_windows()
    (OUT / "expected.json").write_text(
        json.dumps({"cases": dict(sorted(cases.items()))}, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    print(f"{len(cases)} cases, {sum(1 for c in cases.values() if c['expected'])} positive")
