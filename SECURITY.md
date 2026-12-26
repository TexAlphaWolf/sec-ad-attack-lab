# Security policy

## Supported versions

Only the latest release receives fixes.

## Reporting a vulnerability

Please do not open a public issue for a security problem. Use GitHub's
[private vulnerability reporting](https://github.com/TexAlphaWolf/sec-ad-attack-lab/security/advisories/new)
for this repository instead. Describe the problem, how to reproduce it and the version you used; you will get an
answer within a week.

## What this project is, and is not

- `adhunt` is a **detection** tool: it reads domain controller logs and reports attacks in them. It does not attack
  anything.
- The **lab** runs public attack techniques (with [impacket](https://github.com/fortra/impacket)) against a
  throwaway Samba Active Directory domain it provisions itself, inside a container, to generate the events the
  detections are measured on. The attacks target the lab domain (`lab.local`) only; the container needs no network
  of its own, and nothing is exposed. Do not point the attack generator at any domain you are not authorized to
  test.
- The lab's accounts and their weak passwords exist only inside that throwaway domain. The access keys and private
  keys referenced anywhere in the project are made up.

## How the tool treats what it reads

- Log files are untrusted input. They are parsed as data only (JSON, and the binary EVTX format through python-evtx);
  nothing in them is evaluated, and no network connection is made.
- A file that cannot be parsed is reported as an error and the hunt goes on.
- The Docker image for the tool runs as an unprivileged user (uid 10001) with a read-only root filesystem and needs
  only the logs, mounted read-only.
