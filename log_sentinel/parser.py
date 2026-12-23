"""Log parsers for Log Sentinel.

Three line formats are recognised; anything else is ignored (counted as
unparsed by the caller, never an exception):

1. SSH/auth (syslog style)::

       Dec 23 02:10:01 server sshd[1234]: Failed password for invalid user admin from 203.0.113.10 port 51234 ssh2
       Dec 23 02:11:40 server sshd[1234]: Accepted password for amine from 198.51.100.7 port 51240 ssh2

2. Web access log (Apache/Nginx combined)::

       203.0.113.10 - - [23/Dec/2026:02:10:01 +0000] "GET /wp-login.php HTTP/1.1" 404 153 "-" "curl/8.0"

3. Firewall block (UFW / iptables LOG style)::

       Dec 23 02:10:01 server kernel: [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.10 DST=192.0.2.5 PROTO=TCP SPT=40000 DPT=22

Syslog timestamps carry no year; ``year`` (default: current year) is used
so events can be ordered and windowed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Optional

_MONTHS = {name: i for i, name in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}

_IP = r"(?:\d{1,3}\.){3}\d{1,3}"

_AUTH_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<h>\d{2}):(?P<m>\d{2}):(?P<s>\d{2})\s+\S+\s+sshd\[\d+\]:\s+"
    r"(?P<result>Failed|Accepted) password for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>" + _IP + r") port (?P<port>\d+)"
)

_WEB_RE = re.compile(
    r"^(?P<ip>" + _IP + r")\s+\S+\s+\S+\s+"
    r"\[(?P<day>\d{2})/(?P<mon>[A-Z][a-z]{2})/(?P<year>\d{4}):"
    r"(?P<h>\d{2}):(?P<m>\d{2}):(?P<s>\d{2})\s+[^\]]+\]\s+"
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)(?:\s+HTTP/[\d.]+)?"\s+'
    r"(?P<status>\d{3})\s+(?P<size>\d+|-)"
)

_FIREWALL_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<h>\d{2}):(?P<m>\d{2}):(?P<s>\d{2})\s+\S+\s+kernel:.*"
    r"\bSRC=(?P<ip>" + _IP + r")\b.*\bDPT=(?P<dpt>\d+)\b"
)


@dataclass(frozen=True)
class Event:
    """One parsed log line, normalised across formats."""

    timestamp: datetime
    source_ip: str
    kind: str  # "auth_failed" | "auth_success" | "http" | "firewall_block"
    raw: str
    user: Optional[str] = None
    method: Optional[str] = None
    path: Optional[str] = None
    status: Optional[int] = None
    dest_port: Optional[int] = None
    extra: dict = field(default_factory=dict, compare=False)


def _syslog_time(match: re.Match, year: int) -> Optional[datetime]:
    month = _MONTHS.get(match.group("mon"))
    if month is None:
        return None
    try:
        return datetime(
            year, month, int(match.group("day")),
            int(match.group("h")), int(match.group("m")), int(match.group("s")),
            tzinfo=timezone.utc,
        )
    except ValueError:
        return None


def parse_line(line: str, year: Optional[int] = None) -> Optional[Event]:
    """Parse one log line; return ``None`` if it matches no known format."""
    text = line.strip()
    if not text:
        return None
    if year is None:
        year = datetime.now(timezone.utc).year

    match = _AUTH_RE.match(text)
    if match:
        ts = _syslog_time(match, year)
        if ts is None:
            return None
        return Event(
            timestamp=ts,
            source_ip=match.group("ip"),
            kind="auth_failed" if match.group("result") == "Failed" else "auth_success",
            raw=text,
            user=match.group("user"),
            extra={"source_port": int(match.group("port"))},
        )

    match = _WEB_RE.match(text)
    if match:
        month = _MONTHS.get(match.group("mon"))
        if month is None:
            return None
        try:
            ts = datetime(
                int(match.group("year")), month, int(match.group("day")),
                int(match.group("h")), int(match.group("m")), int(match.group("s")),
                tzinfo=timezone.utc,
            )
        except ValueError:
            return None
        return Event(
            timestamp=ts,
            source_ip=match.group("ip"),
            kind="http",
            raw=text,
            method=match.group("method"),
            path=match.group("path"),
            status=int(match.group("status")),
        )

    match = _FIREWALL_RE.match(text)
    if match:
        ts = _syslog_time(match, year)
        if ts is None:
            return None
        return Event(
            timestamp=ts,
            source_ip=match.group("ip"),
            kind="firewall_block",
            raw=text,
            dest_port=int(match.group("dpt")),
        )

    return None


def parse_lines(lines: Iterable[str], year: Optional[int] = None) -> tuple[list[Event], int]:
    """Parse many lines. Returns ``(events sorted by time, unparsed_count)``."""
    events: list[Event] = []
    unparsed = 0
    for line in lines:
        if not line.strip():
            continue
        event = parse_line(line, year=year)
        if event is None:
            unparsed += 1
        else:
            events.append(event)
    events.sort(key=lambda e: e.timestamp)
    return events, unparsed


def parse_file(path: str | Path, year: Optional[int] = None) -> tuple[list[Event], int]:
    """Parse a log file (UTF-8, undecodable bytes replaced)."""
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        return parse_lines(handle, year=year)
