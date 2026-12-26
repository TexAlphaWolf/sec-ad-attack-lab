# Architecture

```
logs ──> sources ──────> Event ──> rules ──> engine ──> report
         samba           (one       9 rules   sort,      text, JSON,
         windows-evtx    normalized            dedup,     Markdown
         windows-json    record)               severity
                                      │
         lab ──> attacks ──> labels ──┴──> measure (lab + trap + datasets) ──> figure
```

**Sources** (`sources/`) read each log into one `Event`. `samba.py` parses the JSON audit lines; `windows.py` reads
a `.evtx` file (per-record XML → fields) and the flattened Windows JSON, both through one field mapper. Addresses,
accounts and Kerberos encryption types are normalized so a rule matches the same thing across sources.

**The model** (`model.py`) is the `Event` (the normalized fields), the `Rule` (id, severity, ATT&CK technique, the
sources it runs on, why it matters, the fix), and the `Finding`. It also holds the event ids and the Kerberos and
replication constants the rules share.

**Rules** (`rules/`) are detector functions registered with `@rule`: `recon.py` (credential guessing, from
authentications), `kerberos.py` (Kerberoasting, AS-REP roasting, Kerberos spraying, from Kerberos events) and
`replication.py` (DCSync, from directory-access events). Several read a time window of events — a spray is many
failures, for different accounts, from one source, close together — through the engine's `windows` helper.

**The engine** (`engine.py`) reads every file given, sorts the events by time, runs the rules whose sources are
present, removes duplicate findings and orders them. `scan` walks folders and recognizes files by extension and
content.

**Reports** (`report.py`): a timeline in text, JSON for scripts, Markdown for a write-up; and the rule catalogue
(docs/rules.md is generated from it).

**The lab** (`lab/`) is a container (Samba + impacket + adhunt). `provision.sh` provisions the domain controller
and seeds the accounts and misconfigurations; `attacks.py` runs the attacks and benign traffic with impacket and
writes the labels; `run_lab.sh` ties them together and leaves the run in `lab-runs/`.

**measure** (`measure.py`) scores the lab runs against their labels, the trap set against its expected rules, and
the datasets against their labelled files, and writes measure.json, measure.md and the figure. matplotlib is only
needed for the figure; python-evtx only for reading `.evtx` files.
