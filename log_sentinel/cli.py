"""Command-line interface: ``python -m log_sentinel LOG [LOG ...]``."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .detector import detect
from .parser import parse_file
from .report import build_report, to_html, to_json


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="log-sentinel",
        description=(
            "Parse SSH auth, web access and firewall logs and flag "
            "brute-force, port-scan and HTTP 404-burst patterns."
        ),
    )
    parser.add_argument("logs", nargs="+", metavar="LOG", help="log file(s) to analyse")
    parser.add_argument("--json", metavar="PATH", help="write a JSON report to PATH")
    parser.add_argument("--html", metavar="PATH", help="write an HTML report to PATH")
    parser.add_argument("--window", type=int, default=300, metavar="SECONDS",
                        help="detection window in seconds (default: 300)")
    parser.add_argument("--brute-force-threshold", type=int, default=5,
                        help="failed logins per window that trigger a finding (default: 5)")
    parser.add_argument("--port-scan-threshold", type=int, default=10,
                        help="distinct ports per window that trigger a finding (default: 10)")
    parser.add_argument("--not-found-threshold", type=int, default=10,
                        help="HTTP 404s per window that trigger a finding (default: 10)")
    parser.add_argument("--year", type=int, default=None,
                        help="year assumed for syslog timestamps (default: current year)")
    parser.add_argument("--fail-on-findings", action="store_true",
                        help="exit with status 2 when findings exist (useful in scripts/cron)")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)

    events = []
    unparsed = 0
    for name in args.logs:
        path = Path(name)
        if not path.is_file():
            print(f"error: no such file: {name}", file=sys.stderr)
            return 1
        file_events, file_unparsed = parse_file(path, year=args.year)
        events.extend(file_events)
        unparsed += file_unparsed
    events.sort(key=lambda e: e.timestamp)

    findings = detect(
        events,
        brute_force_threshold=args.brute_force_threshold,
        port_scan_threshold=args.port_scan_threshold,
        not_found_threshold=args.not_found_threshold,
        window_seconds=args.window,
    )
    report = build_report(
        findings, files=args.logs,
        events_parsed=len(events), lines_unparsed=unparsed,
    )

    print(f"Parsed {len(events)} events from {len(args.logs)} file(s) "
          f"({unparsed} line(s) unparsed).")
    if not findings:
        print("No findings — nothing matched the detection rules. ✅")
    else:
        print(f"{len(findings)} finding(s):")
        for finding in findings:
            print(
                f"  [{finding.severity.upper()}] {finding.rule} "
                f"from {finding.source_ip} ×{finding.count} "
                f"({finding.first_seen:%Y-%m-%d %H:%M:%S} → "
                f"{finding.last_seen:%H:%M:%S} UTC)"
            )
            print(f"      {finding.detail}")

    if args.json:
        Path(args.json).write_text(to_json(report), encoding="utf-8")
        print(f"JSON report written to {args.json}")
    if args.html:
        Path(args.html).write_text(to_html(report), encoding="utf-8")
        print(f"HTML report written to {args.html}")

    if findings and args.fail_on_findings:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
