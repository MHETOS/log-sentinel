"""Tests for Log Sentinel. Run: python3 -m unittest discover -s tests -v"""

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from log_sentinel import detect, parse_line, parse_lines  # noqa: E402
from log_sentinel.cli import main as cli_main  # noqa: E402
from log_sentinel.report import build_report, to_html, to_json  # noqa: E402

YEAR = 2026
SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def auth_fail(ip="203.0.113.10", user="admin", minute=10, second=0):
    return (
        f"Dec 23 02:{minute:02d}:{second:02d} server sshd[1200]: "
        f"Failed password for invalid user {user} from {ip} port 51230 ssh2"
    )


def web_404(ip="203.0.113.55", path="/.env", second=0):
    return (
        f'{ip} - - [23/Dec/2026:02:30:{second:02d} +0000] '
        f'"GET {path} HTTP/1.1" 404 153 "-" "curl/8.0"'
    )


def fw_block(ip="203.0.113.99", dpt=22, second=0):
    return (
        f"Dec 23 02:40:{second:02d} server kernel: [UFW BLOCK] IN=eth0 OUT= "
        f"SRC={ip} DST=192.0.2.5 PROTO=TCP SPT=40000 DPT={dpt} SYN"
    )


class ParserTests(unittest.TestCase):
    def test_parses_failed_ssh_login(self):
        event = parse_line(auth_fail(), year=YEAR)
        self.assertEqual(event.kind, "auth_failed")
        self.assertEqual(event.source_ip, "203.0.113.10")
        self.assertEqual(event.user, "admin")
        self.assertEqual(event.timestamp.year, YEAR)

    def test_parses_accepted_ssh_login(self):
        line = ("Dec 23 02:20:11 server sshd[1310]: Accepted password for amine "
                "from 198.51.100.7 port 51240 ssh2")
        event = parse_line(line, year=YEAR)
        self.assertEqual(event.kind, "auth_success")
        self.assertEqual(event.user, "amine")

    def test_parses_web_access_line(self):
        event = parse_line(web_404(path="/wp-login.php"), year=YEAR)
        self.assertEqual(event.kind, "http")
        self.assertEqual(event.status, 404)
        self.assertEqual(event.method, "GET")
        self.assertEqual(event.path, "/wp-login.php")

    def test_parses_firewall_block(self):
        event = parse_line(fw_block(dpt=3389), year=YEAR)
        self.assertEqual(event.kind, "firewall_block")
        self.assertEqual(event.dest_port, 3389)

    def test_unknown_and_blank_lines_are_ignored_not_fatal(self):
        self.assertIsNone(parse_line("this is not a log line", year=YEAR))
        self.assertIsNone(parse_line("", year=YEAR))
        events, unparsed = parse_lines([auth_fail(), "garbage", "", web_404()], year=YEAR)
        self.assertEqual(len(events), 2)
        self.assertEqual(unparsed, 1)

    def test_events_come_back_time_sorted(self):
        events, _ = parse_lines(
            [auth_fail(minute=12), auth_fail(minute=10), auth_fail(minute=11)], year=YEAR
        )
        self.assertEqual([e.timestamp.minute for e in events], [10, 11, 12])


class DetectorTests(unittest.TestCase):
    def test_brute_force_detected_at_threshold(self):
        lines = [auth_fail(second=s * 10) for s in range(6)]
        events, _ = parse_lines(lines, year=YEAR)
        findings = detect(events)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule, "brute_force")
        self.assertEqual(findings[0].severity, "high")
        self.assertEqual(findings[0].count, 6)

    def test_below_threshold_is_quiet(self):
        events, _ = parse_lines([auth_fail(second=s * 10) for s in range(4)], year=YEAR)
        self.assertEqual(detect(events), [])

    def test_slow_failures_outside_window_are_quiet(self):
        # One failure every 2 minutes: never 5 inside a 300s window.
        lines = [auth_fail(minute=10 + i * 2) for i in range(6)]
        events, _ = parse_lines(lines, year=YEAR)
        self.assertEqual(detect(events), [])

    def test_different_ips_do_not_combine(self):
        lines = [auth_fail(ip=f"203.0.113.{10 + i}", second=i * 5) for i in range(6)]
        events, _ = parse_lines(lines, year=YEAR)
        self.assertEqual(detect(events), [])

    def test_port_scan_counts_distinct_ports(self):
        lines = [fw_block(dpt=1000 + i, second=i * 3) for i in range(12)]
        events, _ = parse_lines(lines, year=YEAR)
        findings = detect(events)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule, "port_scan")
        self.assertEqual(findings[0].count, 12)

    def test_repeated_same_port_is_not_a_scan(self):
        lines = [fw_block(dpt=22, second=i * 3) for i in range(15)]
        events, _ = parse_lines(lines, year=YEAR)
        self.assertEqual(detect(events), [])

    def test_404_burst_detected(self):
        lines = [web_404(path=f"/probe-{i}", second=i * 4) for i in range(12)]
        events, _ = parse_lines(lines, year=YEAR)
        findings = detect(events)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule, "http_404_burst")
        self.assertEqual(findings[0].count, 12)

    def test_normal_traffic_is_quiet(self):
        lines = [
            '198.51.100.7 - - [23/Dec/2026:02:31:10 +0000] "GET / HTTP/1.1" 200 4312 "-" "Mozilla/5.0"',
            web_404(ip="192.0.2.20", path="/typo"),
        ]
        events, _ = parse_lines(lines, year=YEAR)
        self.assertEqual(detect(events), [])


class ReportAndSampleTests(unittest.TestCase):
    def test_sample_logs_produce_one_finding_per_rule(self):
        events, unparsed = [], 0
        for name in ("auth.log", "access.log", "firewall.log"):
            file_events, file_unparsed = parse_lines(
                (SAMPLES / name).read_text(encoding="utf-8").splitlines(), year=YEAR
            )
            events.extend(file_events)
            unparsed += file_unparsed
        findings = detect(events)
        self.assertEqual(
            sorted(f.rule for f in findings),
            ["brute_force", "http_404_burst", "port_scan"],
        )
        self.assertEqual(unparsed, 1)  # the CRON line in auth.log

    def test_json_and_html_reports(self):
        events, _ = parse_lines([auth_fail(second=s * 10) for s in range(6)], year=YEAR)
        report = build_report(detect(events), files=["auth.log"],
                              events_parsed=len(events), lines_unparsed=0)
        parsed = json.loads(to_json(report))
        self.assertEqual(parsed["summary"]["total_findings"], 1)
        self.assertEqual(parsed["findings"][0]["source_ip"], "203.0.113.10")
        page = to_html(report)
        self.assertIn("brute_force", page)
        self.assertIn("203.0.113.10", page)

    def test_html_report_escapes_log_content(self):
        line = web_404(path="/<script>alert(1)</script>")
        events, _ = parse_lines([line] * 12, year=YEAR)
        report = build_report(detect(events), files=["access.log"],
                              events_parsed=len(events), lines_unparsed=0)
        self.assertNotIn("<script>alert(1)</script>", to_html(report))

    def test_cli_missing_file_returns_1(self):
        self.assertEqual(cli_main(["does-not-exist.log"]), 1)

    def test_cli_on_samples_with_fail_on_findings_returns_2(self):
        code = cli_main([
            str(SAMPLES / "auth.log"), "--year", str(YEAR), "--fail-on-findings",
        ])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
