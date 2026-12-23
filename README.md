# 🛡️ Log Sentinel

**A zero-dependency Python tool that reads your server logs and flags brute-force, port-scan and web-scanning patterns.**

Point it at SSH auth logs, Apache/Nginx access logs and UFW/iptables firewall logs;
it parses them, slides a detection window over each source IP, and reports the bursts
that look like attacks — in the terminal, as JSON, and as a self-contained HTML page.

## Why

Every internet-facing server gets probed constantly: SSH password guessing, port
scans, bots hunting for `/.env` and `/wp-login.php`. The evidence is already sitting
in your log files — but nobody reads thousands of lines by eye. Log Sentinel is the
small, auditable tool I wanted as a networks student: standard library only, no
daemon, no account, no data leaving the machine. Run it by hand after an incident,
or from cron with `--fail-on-findings`.

## Features

- **Three log formats, auto-detected per line**
  - SSH/auth (syslog): `Failed/Accepted password … from <ip>`
  - Web access (Apache/Nginx combined log format)
  - Firewall blocks (UFW/iptables `SRC=… DPT=…`)
  - Unknown lines are counted as unparsed, never fatal.
- **Three detectors**, each with a sliding time window per source IP:
  - `brute_force` *(high)* — ≥ 5 failed SSH logins in 5 minutes (configurable),
    with the targeted usernames.
  - `port_scan` *(medium)* — ≥ 10 **distinct** destination ports probed in the
    window (repeated hits on one port don't count).
  - `http_404_burst` *(medium)* — ≥ 10 HTTP 404s in the window, a classic sign of
    content/vulnerability scanning.
  - One finding per burst, not one per event, so a long attack stays readable.
- **Three outputs**: human-readable terminal summary, machine-readable JSON
  (summary counts + findings with evidence lines), and a single-file HTML report
  (inline CSS, escaped log content, works offline).
- **Script-friendly**: `--fail-on-findings` exits with status `2` when something is
  found, `0` when clean, `1` on usage errors such as a missing file.
- **Safe sample data**: the bundled logs use only documentation IP ranges
  (RFC 5737 TEST-NET), so you can try everything without touching real logs.

## Quickstart

Requires Python 3.10+. No dependencies to install.

```bash
git clone https://github.com/MHETOS/log-sentinel.git
cd log-sentinel

# Analyse the bundled sample logs and write both reports:
python3 -m log_sentinel samples/auth.log samples/access.log samples/firewall.log \
    --json report.json --html report.html
```

### Example output

```text
Parsed 38 events from 3 file(s) (1 line(s) unparsed).
3 finding(s):
  [HIGH] brute_force from 203.0.113.10 ×8 (2026-12-23 02:10:00 → 02:12:20 UTC)
      8 failed SSH logins in 140s targeting user(s): admin, oracle, root, test, ubuntu
  [MEDIUM] http_404_burst from 203.0.113.55 ×12 (2026-12-23 02:30:00 → 02:30:44 UTC)
      12 HTTP 404 responses in 44s across 12 distinct path(s) — possible content scanning
  [MEDIUM] port_scan from 203.0.113.99 ×12 (2026-12-23 02:40:00 → 02:40:33 UTC)
      12 distinct destination ports probed: 21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389
JSON report written to report.json
HTML report written to report.html
```

Open `report.html` in a browser for a dark, table-based report with severity badges
and expandable evidence lines per finding.

### Analyse your own logs

```bash
python3 -m log_sentinel /var/log/auth.log /var/log/nginx/access.log --html report.html

# Tune the rules: stricter brute-force, wider window
python3 -m log_sentinel /var/log/auth.log --brute-force-threshold 3 --window 600

# In cron/scripts: non-zero exit when something is found
python3 -m log_sentinel /var/log/auth.log --fail-on-findings || echo "check the logs!"
```

> Syslog timestamps have no year, so the current year is assumed; pass
> `--year 2025` when analysing older logs. All times are reported in UTC.

Run `python3 -m log_sentinel --help` for every option.

### Run the tests

```bash
python3 -m unittest discover -s tests -v
```

19 tests cover the three parsers, each detector (including "slow drip" and
"different IPs don't combine" cases), the JSON/HTML reports, HTML escaping of log
content, and the CLI exit codes.

## Project layout

| Path | Role |
|---|---|
| `log_sentinel/parser.py` | Line parsers → normalised `Event` objects |
| `log_sentinel/detector.py` | Sliding-window detectors → `Finding` objects |
| `log_sentinel/report.py` | JSON + HTML report builders |
| `log_sentinel/cli.py` | `argparse` CLI (`python -m log_sentinel`) |
| `samples/` | Fictional sample logs (RFC 5737 IPs) |
| `tests/test_log_sentinel.py` | `unittest` suite |

## Tech

- Python 3.10+, **standard library only** (`re`, `argparse`, `json`, `html`,
  `dataclasses`, `unittest`)
- No network access, no telemetry — analysis is fully local

## Roadmap

- [ ] Successful login *after* a brute-force burst → critical finding
- [ ] GeoIP / ASN enrichment from a local database file (still offline)
- [ ] `journald` JSON export and ISO-8601 syslog format support
- [ ] Allow-list file for known scanners / monitoring IPs
- [ ] Optional fail2ban-style ban command output (dry-run by default)

## License

MIT © 2026 WAHBI Mohamed Amine — see [LICENSE](LICENSE).
