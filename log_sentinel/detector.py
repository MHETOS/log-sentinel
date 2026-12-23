"""Attack-pattern detection over parsed events.

Each detector slides a time window over one source IP's events. When the
window first reaches the threshold, one finding is emitted for that burst
and the detector then skips past the burst, so a long attack produces one
finding per burst instead of one per event.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from .parser import Event


@dataclass(frozen=True)
class Finding:
    rule: str  # "brute_force" | "port_scan" | "http_404_burst"
    source_ip: str
    severity: str  # "high" | "medium"
    count: int
    first_seen: datetime
    last_seen: datetime
    detail: str
    evidence: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict:
        return {
            "rule": self.rule,
            "source_ip": self.source_ip,
            "severity": self.severity,
            "count": self.count,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "detail": self.detail,
            "evidence": list(self.evidence),
        }


def _bursts(events: list[Event], window: timedelta, threshold: int):
    """Yield ``(start_index, end_index)`` bursts reaching ``threshold``
    events inside ``window``. ``events`` must be time-sorted."""
    i = 0
    n = len(events)
    while i < n:
        j = i
        while j < n and events[j].timestamp - events[i].timestamp <= window:
            j += 1
        # events[i:j] fall inside the window starting at i.
        if j - i >= threshold:
            yield i, j
            i = j  # skip past this burst
        else:
            i += 1


def _by_ip(events: list[Event]) -> dict[str, list[Event]]:
    grouped: dict[str, list[Event]] = defaultdict(list)
    for event in events:
        grouped[event.source_ip].append(event)
    for group in grouped.values():
        group.sort(key=lambda e: e.timestamp)
    return grouped


def detect_brute_force(events, threshold=5, window_seconds=300):
    findings = []
    failures = [e for e in events if e.kind == "auth_failed"]
    for ip, group in _by_ip(failures).items():
        for start, end in _bursts(group, timedelta(seconds=window_seconds), threshold):
            burst = group[start:end]
            users = sorted({e.user for e in burst if e.user})
            findings.append(Finding(
                rule="brute_force",
                source_ip=ip,
                severity="high",
                count=len(burst),
                first_seen=burst[0].timestamp,
                last_seen=burst[-1].timestamp,
                detail=(
                    f"{len(burst)} failed SSH logins in "
                    f"{int((burst[-1].timestamp - burst[0].timestamp).total_seconds())}s "
                    f"targeting user(s): {', '.join(users) or 'unknown'}"
                ),
                evidence=tuple(e.raw for e in burst[:3]),
            ))
    return findings


def detect_port_scan(events, threshold=10, window_seconds=300):
    """Distinct destination ports probed by one IP inside the window."""
    findings = []
    blocks = [e for e in events if e.kind == "firewall_block" and e.dest_port is not None]
    for ip, group in _by_ip(blocks).items():
        window = timedelta(seconds=window_seconds)
        i = 0
        while i < len(group):
            ports: dict[int, Event] = {}
            j = i
            while j < len(group) and group[j].timestamp - group[i].timestamp <= window:
                ports.setdefault(group[j].dest_port, group[j])
                j += 1
            if len(ports) >= threshold:
                burst = group[i:j]
                findings.append(Finding(
                    rule="port_scan",
                    source_ip=ip,
                    severity="medium",
                    count=len(ports),
                    first_seen=burst[0].timestamp,
                    last_seen=burst[-1].timestamp,
                    detail=(
                        f"{len(ports)} distinct destination ports probed: "
                        + ", ".join(str(p) for p in sorted(ports)[:15])
                        + (" …" if len(ports) > 15 else "")
                    ),
                    evidence=tuple(e.raw for e in burst[:3]),
                ))
                i = j
            else:
                i += 1
    return findings


def detect_404_burst(events, threshold=10, window_seconds=300):
    findings = []
    not_found = [e for e in events if e.kind == "http" and e.status == 404]
    for ip, group in _by_ip(not_found).items():
        for start, end in _bursts(group, timedelta(seconds=window_seconds), threshold):
            burst = group[start:end]
            paths = sorted({e.path for e in burst if e.path})
            findings.append(Finding(
                rule="http_404_burst",
                source_ip=ip,
                severity="medium",
                count=len(burst),
                first_seen=burst[0].timestamp,
                last_seen=burst[-1].timestamp,
                detail=(
                    f"{len(burst)} HTTP 404 responses in "
                    f"{int((burst[-1].timestamp - burst[0].timestamp).total_seconds())}s "
                    f"across {len(paths)} distinct path(s) — possible content scanning"
                ),
                evidence=tuple(e.raw for e in burst[:3]),
            ))
    return findings


def detect(
    events,
    brute_force_threshold=5,
    port_scan_threshold=10,
    not_found_threshold=10,
    window_seconds=300,
):
    """Run all detectors; findings sorted by first_seen then rule."""
    findings = []
    findings += detect_brute_force(events, brute_force_threshold, window_seconds)
    findings += detect_port_scan(events, port_scan_threshold, window_seconds)
    findings += detect_404_burst(events, not_found_threshold, window_seconds)
    findings.sort(key=lambda f: (f.first_seen, f.rule, f.source_ip))
    return findings
