# Method

## One normalized event

Every log line, whatever its source, becomes one `Event` with the fields a rule reads: the time, the event id, the
account, the source address, the outcome, and — where the source records them — the Kerberos ticket encryption
type and the directory rights a privileged operation used. A field a source does not carry stays empty, and a rule
that needs it skips the event rather than guessing. The sources:

- **Samba** (`samba`): the JSON audit lines a Samba AD domain controller writes with
  `log level = ... auth_json_audit:3 dsdb_json_audit:3`. One object per authentication, with the account, the
  outcome, the service (LDAP, SMB, Kerberos) and the address.
- **Windows events from a file** (`windows-evtx`): Windows Security events in a `.evtx` file, read with
  [python-evtx](https://github.com/williballenthin/python-evtx).
- **Windows events as JSON** (`windows-json`): the same events in the flattened JSON that Windows Event Forwarding
  and the research datasets ship.

Addresses are made one spelling (an IPv4-mapped IPv6 address `::ffff:10.0.0.1` folds to `10.0.0.1`, a Samba
`ipv4:host:port` loses its port), accounts are reduced to the bare name (`user@DOMAIN` and `DOMAIN\user` both become
`user`), and the Kerberos encryption type is normalized (`0x00000017` and `0x17` are the same RC4).

## What each source records, and where each rule runs

A Windows domain controller records, for each Kerberos ticket, its **encryption type** (event 4769) and, for each
privileged directory operation, the **rights** it used (event 4662). Those two fields are the signal for
Kerberoasting (a service ticket requested with RC4, so the hash can be cracked) and DCSync (the directory
replication rights used by something that is not a domain controller).

Samba's audit log does **not** record them: its authentication events are rich (account, outcome, service, address)
but its KDC events carry no encryption type, no service principal name, no rights. This is a property of Samba, and
it decides where each rule runs:

- **Samba lab, live** — ADH001–ADH004 (password spraying, brute force, a guessed password that worked). These read
  authentication successes and failures, which Samba records fully, so the lab detects them end to end on the
  domain controller's own log. They also run on Windows events, where the same fields exist.
- **Windows events** — ADH010–ADH013 (Kerberoasting, ticket harvesting, AS-REP roasting, Kerberos spraying) and
  ADH020 (DCSync). These need the encryption type, the pre-authentication type or the replication rights, so they
  run on Windows telemetry, where those fields are present.

## The measurement

Three parts, each with its own ground truth or lack of it.

1. **The lab (ground truth).** The attack generator writes a `labels.json` saying which account and source each
   attack used and when. The detections are run on the domain controller's audit log, and scored against the labels:
   every labelled attack should be detected, and the benign logins mixed in should raise nothing. This is the only
   part that measures the whole pipeline — provision, attack, log, detect — against a known truth.
2. **The trap set (regression).** `bench/trap/` holds, for every rule, a positive case (events that must produce it)
   and a negative case (a near miss that must not), written in the real Samba and Windows log formats. These are the
   unit tests of the rules: synthetic events, with reserved example addresses and made-up accounts, that pin each
   rule's behaviour. A rule's own score on them is a regression test, not an independent measurement.
3. **A public dataset (real telemetry, no ground truth of our own).** `bench/datasets.json` lists
   [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES), a public collection of recorded
   Windows attack telemetry, pinned to a commit. For the files its author labelled as a given technique, the
   measurement checks the matching rule fires on real domain-controller events; it also counts every finding each
   rule makes across the files it reads. Only the labelled files are fetched (a sparse checkout), so the download
   is small; the dataset is not redistributed here.

`tools/run_real.ps1` runs all three on a PC with Docker: the lab in a container, the dataset fetched at its pinned
commit, and `adhunt measure` over both. DCSync (`CA_DCSync_4662.evtx`) and password spraying over Kerberos
(`kerberos_pwd_spray_4771.evtx`) are the two labelled attacks, and both are detected on this real telemetry.

## A note on the public samples

The curated samples are modern: their Kerberos tickets use AES, not the RC4 that Kerberoasting asks for, so the
Kerberoasting rule correctly stays silent on them — not failing to detect an attack, but declining to flag a normal
AES ticket. Kerberoasting and AS-REP roasting are therefore measured on the trap set (events in the real format,
labelled) and on any dataset sample that does carry the RC4 signal; DCSync and Kerberos spraying are measured on the
real labelled samples directly.
