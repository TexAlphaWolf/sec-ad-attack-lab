"""Reading events from each kind of log into one normalized stream.

- ``samba``: the JSON audit lines a Samba AD domain controller writes (the lab).
- ``windows-evtx``: Windows Security events in a .evtx file (the public attack-sample datasets).
- ``windows-json``: the same Windows events in the JSON form the research datasets ship.

Each reader yields ``Event``s; the engine sorts them by time and runs the rules. A file is recognized by its
extension and, for JSON, by a quick look at its content.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

from adhunt.model import Event

_IPV4_MAPPED = re.compile(r"^::ffff:(\d+\.\d+\.\d+\.\d+)$", re.IGNORECASE)
_ADDR = re.compile(r"^\[(.+)\]:\d+$")  # [2001:db8::1]:445 -> 2001:db8::1


def clean_ip(value: str | None) -> str:
    """One spelling for an address: drop a Samba "ipv4:"/"ipv6:" prefix and its trailing port, unwrap a bracketed
    [ipv6]:port, and fold an IPv4-mapped IPv6 address (::ffff:10.0.0.1) to its IPv4 form. A bare address (including
    a plain IPv6 such as fe80::1) is left as it is, and "-" becomes empty."""
    if not value or value.strip() in ("-", "::"):
        return ""
    text = value.strip()
    if text.startswith(("ipv4:", "ipv6:")):  # Samba writes ipv4:host:port
        text = text[5:].rsplit(":", 1)[0] if text[:5] == "ipv4:" else text[5:]
    bracketed = _ADDR.match(text)  # [2001:db8::1]:445
    if bracketed:
        text = bracketed.group(1)
    mapped = _IPV4_MAPPED.match(text)
    return mapped.group(1) if mapped else text


def enctype(value: str | None) -> str:
    """A Kerberos ticket encryption type as a short hex string: "0x00000017" and "0x17" both become "0x17"."""
    if not value:
        return ""
    text = value.strip().lower()
    try:
        return f"0x{int(text, 16):x}"
    except ValueError:
        return text


def account(value: str | None) -> str:
    """A bare account name: drop a realm (user@DOMAIN) and a NetBIOS prefix (DOMAIN\\user), and lower-case it so
    the same account matches across events that spell it differently. A machine account keeps its trailing $."""
    if not value or value == "-":
        return ""
    text = value.split("@", 1)[0]
    text = text.split("\\", 1)[-1]
    return text.strip().lower()


def read(path: Path) -> Iterator[Event]:
    from adhunt.sources import samba, windows

    if path.suffix.lower() == ".evtx":
        yield from windows.read_evtx(path)
        return
    # any other file is read as text and recognized by its content: Samba audit lines carry a "type" of
    # "Authentication" or "KDC Authorization"; otherwise it is treated as Windows events in JSON
    text = path.read_text(encoding="utf-8-sig", errors="replace")
    if '"type": "Authentication"' in text or '"type": "KDC Authorization"' in text or '"Authentication":' in text:
        yield from samba.read_json(path, text)
    else:
        yield from windows.read_json(path, text)


def parse_time(value: str | None) -> datetime | None:
    if not value:
        return None
    text = value.strip().replace("Z", "+00:00")
    if " " in text and "T" not in text:
        text = text.replace(" ", "T", 1)
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
