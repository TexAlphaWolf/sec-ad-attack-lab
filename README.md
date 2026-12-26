# sec-ad-attack-lab

[![CI](https://github.com/TexAlphaWolf/sec-ad-attack-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/TexAlphaWolf/sec-ad-attack-lab/actions/workflows/ci.yml)
[![CodeQL](https://github.com/TexAlphaWolf/sec-ad-attack-lab/actions/workflows/codeql.yml/badge.svg)](https://github.com/TexAlphaWolf/sec-ad-attack-lab/actions/workflows/codeql.yml)

An Active Directory attack lab and the detections for it. `adhunt` reads domain controller logs — the JSON audit
log a **Samba AD** DC writes, and **Windows Security events** (`.evtx` files or their JSON form) — and reports the
attacks in them: password spraying, brute force, Kerberoasting, AS-REP roasting, DCSync. **9 rules**, each mapped
to a MITRE ATT&CK technique, with the reason it matters and the fix ([docs/rules.md](docs/rules.md)).

It is measured, not asserted. A throwaway Samba AD domain controller is **provisioned, attacked, and detected**
end to end in a container (and on every push in CI); the rules also run against a **public dataset of real Windows
attack telemetry** ([EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES)), pinned to a commit. The numbers below come from that measurement.

Two honest design points:

- **One rule, every source.** A log line from Samba, from an `.evtx` file, or from the JSON the research datasets
  ship becomes the same normalized event, so a rule is written once and runs on all three.
- **Each detection runs where its signal is.** Samba's audit log records authentications richly (account, outcome,
  source, service), so spraying, brute force and guessing are detected live in the lab. It does **not** record the
  Kerberos ticket encryption type or the directory replication rights, so Kerberoasting, AS-REP roasting and DCSync
  are detected on Windows events, where those fields exist — which is how they are detected in the real world.

## Results

From `adhunt measure` ([docs/results/measure.md](docs/results/measure.md),
[measure.json](docs/results/measure.json); reproduce with `tools/run_real.ps1`):

- **Lab (ground truth).** A throwaway Samba AD domain controller is provisioned, attacked and its audit log hunted,
  all in a container. **3 of 3 attacks detected** (password spraying, brute force, a guessed password), **0 false
  alarms** on the benign logins mixed in.
- **Trap set (regression).** 19 cases of events in the real Samba and Windows formats, 9 with a planted attack:
  **recall 100% (9/9)**, **0 false alarms** on the 10 near misses — so every rule fires on what it should and stays
  silent on the look-alikes.
- **Real Windows telemetry** ([EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES), pinned):
  the two labelled domain-controller captures, **DCSync** (`CA_DCSync_4662.evtx`, event 4662 + the replication
  rights) and **password spraying over Kerberos** (`kerberos_pwd_spray_4771.evtx`), are **both detected**.

Kerberoasting and AS-REP roasting are covered by the trap set and by any RC4 sample: the curated public captures use
AES tickets, which the Kerberoasting rule correctly does not flag ([docs/method.md](docs/method.md)).

![measurement](docs/results/measure.png)

## Quick start

```bash
pip install .                       # Python 3.11 or later
adhunt rules                        # the 9 detection rules
adhunt hunt path/to/Security.evtx   # hunt a Windows event log
adhunt hunt /var/log/samba          # or a Samba domain controller's logs
```

Run the whole lab (a throwaway Samba AD domain controller, attacked, in one container) and hunt its logs, with
Docker:

```bash
docker compose -f lab/docker-compose.yml run --rm lab   # writes lab-runs/run1/
adhunt hunt lab-runs/run1/dc-audit.log
```

```
HIGH     ADH001 Password spraying [T1110.003]
    12 accounts failed from 10.6.6.66 in 11 s (alice, bob, carol, dave, erin, frank...)
HIGH     ADH002 Brute force against one account [T1110.001]
    13 failed logins for bob from 10.6.6.66 in 8 s
CRITICAL ADH003 Successful login after many failures [T1110]
    carol logged in from 10.6.6.66 after 10 failures
```

## The lab

`lab/` builds an Ubuntu container with Samba, the attack tools and `adhunt`. On start it:

1. **provisions** a throwaway domain (`lab.local`) with a domain controller (`lab/provision.sh`), and seeds it with
   ordinary accounts and the usual mistakes: a service account with a service principal name and a weak password
   (kerberoastable), and an account that does not require Kerberos pre-authentication (AS-REP roastable);
2. **attacks** it (`lab/attacks.py`) with [impacket](https://github.com/fortra/impacket) — password spraying, brute
   force, a guessed password — mixed with benign logins, and writes a `labels.json` saying which account and source
   each attack used;
3. leaves the domain controller's **audit log** and the labels in `lab-runs/run1/`.

Everything happens inside the container, against the lab domain only; nothing is exposed and nothing reaches a real
system. The detections are then run over the log with `adhunt hunt`, and scored against the labels with
`adhunt measure`.

## The rules

| Rule | Severity | Technique | Detects | Source |
|---|---|---|---|---|
| ADH001 | high | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) | password spraying | any |
| ADH002 | high | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | brute force against one account | any |
| ADH003 | critical | [T1110](https://attack.mitre.org/techniques/T1110/) | a guessed password that worked | any |
| ADH004 | high | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | brute force from many sources | any |
| ADH010 | high | [T1558.003](https://attack.mitre.org/techniques/T1558/003/) | Kerberoasting (RC4 service ticket) | Windows |
| ADH011 | medium | [T1558.003](https://attack.mitre.org/techniques/T1558/003/) | harvesting many service tickets | Windows |
| ADH012 | high | [T1558.004](https://attack.mitre.org/techniques/T1558/004/) | AS-REP roasting | Windows |
| ADH013 | high | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) | password spraying over Kerberos | Windows |
| ADH020 | critical | [T1003.006](https://attack.mitre.org/techniques/T1003/006/) | DCSync by a non-controller | Windows |

"any" means the rule runs on both the Samba lab and Windows events. Every rule, its reasoning, its fix and the
events it reads: [docs/rules.md](docs/rules.md) (generated by `adhunt rules -f markdown`).

## Usage

```
adhunt hunt PATH... [-f text|json|markdown] [-o FILE] [--only IDS] [--skip IDS]
                    [--min-severity LEVEL] [--fail-on LEVEL|none]
adhunt rules [-f text|json|markdown]
adhunt measure --list bench/datasets.json --datasets datasets --lab lab-runs --trap bench/trap --out docs/results
adhunt render docs/results/measure.json -o measure.md --figure measure.png
```

A path can be an `.evtx` file, a JSON event log, a Samba `log.*`, or a folder of them. `hunt` exits **1** when a
finding reaches the `--fail-on` severity (any by default), **0** otherwise, **2** on a bad path — so it can gate a
pipeline over collected logs.

## Documentation

- [docs/rules.md](docs/rules.md): every rule, with its ATT&CK technique and fix.
- [docs/method.md](docs/method.md): the normalized event, what each source records, how the rules are measured.
- [docs/architecture.md](docs/architecture.md): sources, rules, engine, reports, the lab.
- [docs/limitations.md](docs/limitations.md): what it does not do, and why the two sources.

## Development

```bash
pip install -e ".[dev]"
ruff check . && ruff format --check . && mypy && pytest --cov
```

CI runs the same on Python 3.11–3.14, on Linux and Windows; **builds the lab container, provisions a Samba domain
controller, attacks it and checks the detections fire**; runs the rules against the pinned public dataset; and runs
the Docker image end to end. See [CONTRIBUTING.md](CONTRIBUTING.md) to add a rule.

## License

MIT, see [LICENSE](LICENSE). The public dataset (EVTX-ATTACK-SAMPLES, GPL-3.0) is downloaded at measurement time, pinned to a commit, and not
redistributed here.
