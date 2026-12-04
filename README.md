# LogSentinel

LogSentinel reads web server access logs (Nginx / Apache) and finds attacks in them. It is a lightweight detection tool for the blue team: SQL injection, XSS, path traversal, command injection, probes for sensitive files, brute-force logins and directory scanning. Each finding is mapped to **MITRE ATT&CK** and the **OWASP Top 10**.

![HTML report](docs/report-screenshot.png)

## Features

| Detection | How it works | MITRE ATT&CK | OWASP Top 10 (2021) |
| --- | --- | --- | --- |
| SQL injection | Signature on the decoded URL (`UNION SELECT`, `' OR '1'='1`, `SLEEP()`, `information_schema`) | T1190 | A03 Injection |
| Cross-site scripting | `<script>`, `onerror=`, `javascript:` and similar | T1190 | A03 Injection |
| Path traversal / LFI | `../`, `/etc/passwd`, `/proc/self/` | T1190 | A01 Broken Access Control |
| OS command injection | `; whoami`, `\| cat`, `` `cmd` ``, `$(cmd)` | T1190 | A03 Injection |
| Sensitive file probes | `/.env`, `/.git/`, `wp-config.php`, `*.bak`, `*.sql` | T1595.003 | A05 Security Misconfiguration |
| Attack tools | User agents of sqlmap, nikto, nmap, gobuster, ffuf, nuclei, hydra… (once per IP) | T1595 | – |
| Brute-force login | N failed `POST /login` (401/403) from one IP inside a sliding time window | T1110 | A07 Identification and Authentication Failures |
| **Login after brute force** | A successful login from an IP that was brute-forcing — possible account compromise | T1078 | A07 Identification and Authentication Failures |
| Directory scanning | N `404` responses from one IP inside a sliding time window | T1595.003 | A05 Security Misconfiguration |

Security details worth noting:

- **Evasion-resistant matching.** URLs are decoded up to three times before matching, so double-encoded payloads such as `..%252F..%252Fetc%252Fpasswd` are still caught.
- **Safe reporting.** The log itself contains attacker payloads. The HTML report escapes every value and sets a strict Content-Security-Policy, so opening the report cannot trigger stored XSS.
- **Low noise.** Tool user agents are reported once per IP, and each brute-force or scanning burst produces one alert, not one per request.
- **CI-friendly.** `--fail-on high` makes the process exit with code 2 when high-severity findings exist.

## Quick start

Requires Python 3.9+. No third-party packages are needed to run it.

```bash
git clone https://github.com/Argus583/logsentinel.git
cd logsentinel
python -m logsentinel samples/access.log --html report.html --json report.json
```

Example output on the included sample log:

```
LogSentinel report
============================================================
Requests analysed : 193
Unparsed lines    : 1
Findings          : 24 (high 13, medium 11, low 0)

Top suspicious IPs:
  203.0.113.99       10 findings
  203.0.113.45       6 findings
  198.51.100.200     6 findings
  203.0.113.150      2 findings
...
  [HIGH  ] 2026-12-04 09:24:12 203.0.113.150    BRUTE_FORCE          line 163: 10 failed logins within 5 min
  [HIGH  ] 2026-12-04 09:24:52 203.0.113.150    BRUTE_FORCE_SUCCESS  line 168: POST /login -> 200
```

## Options

| Option | Default | Meaning |
| --- | --- | --- |
| `--html FILE` | – | Save an HTML report |
| `--json FILE` | – | Save findings as JSON (for a SIEM or further processing) |
| `--min-severity low\|medium\|high` | `low` | Hide findings below this level |
| `--brute-force-threshold N` | `10` | Failed logins per IP that trigger an alert |
| `--brute-force-window MIN` | `5` | Time window for brute-force detection, minutes |
| `--scan-threshold N` | `20` | 404 responses per IP that trigger an alert |
| `--scan-window MIN` | `1` | Time window for scan detection, minutes |
| `--fail-on low\|medium\|high` | – | Exit with code 2 if a finding of this level or higher exists |

## SIEM Dashboard

LogSentinel also ships with an interactive web dashboard — upload a log file and get charts, a findings table and top suspicious IPs in the browser.

![Dashboard preview](docs/report-screenshot.png)

**Run the dashboard:**

```bash
# 1. Install Flask (only needed for the dashboard)
pip install flask

# 2. Start the server
python dashboard/app.py
```

Then open **http://127.0.0.1:5000** in your browser, upload any `.log` file and click **Analyze Log**.

What you see:

| Section | Description |
| --- | --- |
| Summary cards | Total requests, findings, high and medium counts |
| Severity chart | Doughnut chart — high / medium / low distribution |
| Attack types chart | Bar chart — findings grouped by rule (SQLI, XSS, BRUTE\_FORCE…) |
| Top suspicious IPs | Visual bar for the five most active attacker IPs |
| Findings table | Full list with time, IP, MITRE ATT&CK tag, line number and evidence |

## Project structure

```
logsentinel/
├── logsentinel/
│   ├── parser.py     # Combined Log Format parser
│   ├── rules.py      # signature rules + URL normalisation
│   ├── detector.py   # signature matching and sliding-window behavioural rules
│   ├── report.py     # console, JSON and HTML reports
│   └── __main__.py   # command-line interface
├── dashboard/
│   ├── app.py                    # Flask application
│   └── templates/
│       ├── index.html            # upload page
│       └── results.html          # charts and findings
├── samples/access.log  # synthetic log with normal traffic and attacks
├── tests/              # pytest suite
└── .github/workflows/tests.yml
```

## Tests

```bash
pip install -r requirements-dev.txt
pytest
```

The suite covers the parser, every detection rule, false-positive checks on normal traffic (for example `?page=2&id=5` must not look like command injection), the sliding windows, and the HTML escaping of attacker payloads.

## Limitations and next steps

- Signature rules catch common payloads, not every obfuscation; a determined attacker can bypass regex rules.
- Only the Combined Log Format is supported for now.
- Planned: real-time mode (`tail -f`), GeoIP for attacker IPs, export to Elastic / Splunk, a rule file in YAML so rules can be added without code changes.

The sample log is synthetic and uses IP addresses reserved for documentation (RFC 5737).

## License

MIT © 2026 Sultanbek Talantbekov
