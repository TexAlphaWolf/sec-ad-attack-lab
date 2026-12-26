# Changelog

## 1.0.0

First release. 9 rules for Active Directory attacks — password spraying, brute force, a guessed password, distributed
brute force, Kerberoasting, service-ticket harvesting, AS-REP roasting, Kerberos spraying and DCSync — each mapped to
a MITRE ATT&CK technique with the reason it matters and the fix. One normalized event from three sources: a Samba AD
domain controller's JSON audit log, Windows Security events in .evtx files, and the JSON form the research datasets
ship. A container lab that provisions a throwaway Samba domain, attacks it and detects the attacks end to end; a trap
set of labelled events in the real formats; and a measurement against public datasets of real Windows attack
telemetry, pinned to a commit. Reports in text, JSON and Markdown, and a Docker image that runs as an unprivileged
user with a read-only root filesystem.
