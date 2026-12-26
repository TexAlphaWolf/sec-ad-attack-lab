# Measurement

adhunt 1.0.0. 9 rules (4 on the Samba lab, 9 on Windows events).

## Lab (ground truth)

Attacks run against a live Samba AD domain controller, with benign logins mixed in. **3 of 3 attacks detected**, **0 false alarms** on the benign traffic.

| Run | Events | Attacks | Detected | False alarms |
|---|---:|---:|---:|---:|
| run1 | 38 | 3 | 3 | 0 |

## Trap set (regression)

19 cases of events in the real log formats, 9 with an attack. Recall **100.0%** (9/9), **0** false alarms on 10 near misses.


## Public datasets

Real Windows telemetry, pinned to a commit.

### [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES/tree/4ceed2f4706daf601c212a8f91c113dd85349a2c) (GPL-3.0)

280 files, 37,364 events, 2 findings.

| Labelled attack | Rule | Technique | Detected |
|---|---|---|---|
| `CA_DCSync_4662.evtx` | ADH020 | T1003.006 | yes |
| `kerberos_pwd_spray_4771.evtx` | ADH013 | T1110.003 | yes |

Findings by rule: ADH013 1, ADH020 1.

## Rules

| Rule | Severity | Technique | Lab | Trap | Datasets |
|---|---|---|---|---|---|
| ADH001 | high | T1110.003 | ✓ | ✓ |  |
| ADH002 | high | T1110.001 | ✓ | ✓ |  |
| ADH003 | critical | T1110 | ✓ | ✓ |  |
| ADH004 | high | T1110.001 |  | ✓ |  |
| ADH010 | high | T1558.003 |  | ✓ |  |
| ADH011 | medium | T1558.003 |  | ✓ |  |
| ADH012 | high | T1558.004 |  | ✓ |  |
| ADH013 | high | T1110.003 |  | ✓ | ✓ |
| ADH020 | critical | T1003.006 |  | ✓ | ✓ |
