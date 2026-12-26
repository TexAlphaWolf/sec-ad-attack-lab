# Limitations

- **Two sources, by necessity.** Samba's audit log records authentications richly but not the Kerberos ticket
  encryption type or the directory replication rights, so Kerberoasting, AS-REP roasting and DCSync cannot be
  detected from a Samba log — only from Windows events, which record those fields. The lab is therefore the ground
  truth for the credential-guessing rules; the Kerberos and DCSync rules are measured on Windows telemetry.
- **Detection, not prevention, and after the fact.** `adhunt` reads logs that already exist; it does not watch a
  domain live, block anything, or collect the logs itself. Pointing it at a folder of forwarded logs on a schedule
  is the intended use.
- **Thresholds are fixed.** Password spraying, brute force and ticket harvesting fire on counts within a time window
  (five accounts, eight failures, ten minutes). These suit a small domain and the lab; a large or unusual
  environment would tune them. A low-and-slow attack under the thresholds is not caught.
- **No host telemetry.** The rules read domain controller events (authentication, Kerberos, directory access). They
  do not read Sysmon or endpoint logs, so techniques that only show there (LSASS dumping, a malicious process) are
  out of scope, even where a dataset contains them.
- **The lab is Samba, not Windows.** The live pipeline uses a Samba AD domain controller, which is a faithful AD
  implementation for authentication and LDAP but is not a Windows DC. The Windows-specific detections are validated
  against real Windows telemetry from the public dataset instead.
- **Agreement with the datasets is coverage, not accuracy.** On the public dataset there is no ground truth beyond
  the files its author labelled; the measurement reports whether the mapped rule fires on those, and how many
  findings each rule makes overall, not a precision or recall against a full truth.
- **A domain controller, not the whole kill chain.** The rules cover initial credential access and the two classic
  domain-dominance moves (DCSync, roasting). Lateral movement, persistence and exfiltration are not modelled.
