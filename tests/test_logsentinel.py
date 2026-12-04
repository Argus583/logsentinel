from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from logsentinel.__main__ import main
from logsentinel.detector import Config, detect, filter_by_severity
from logsentinel.parser import LogEntry, parse_line
from logsentinel.report import summarize, to_html
from logsentinel.rules import normalize

SAMPLE_LOG = Path(__file__).resolve().parent.parent / "samples" / "access.log"
TZ = timezone(timedelta(hours=6))
START = datetime(2026, 12, 4, 10, 0, 0, tzinfo=TZ)


def entry(path="/", ip="192.0.2.1", status=200, method="GET", ua="Mozilla/5.0", seconds=0, line=1):
    return LogEntry(line, ip, START + timedelta(seconds=seconds), method, path, status, 100, ua)


def rule_ids(findings):
    return {f.rule_id for f in findings}


# --- parser -----------------------------------------------------------------

def test_parse_combined_log_line():
    line = (
        '203.0.113.7 - - [04/Dec/2026:10:15:32 +0600] "GET /index.html HTTP/1.1" '
        '200 512 "-" "Mozilla/5.0"'
    )
    parsed = parse_line(line, 3)
    assert parsed.ip == "203.0.113.7"
    assert parsed.method == "GET"
    assert parsed.path == "/index.html"
    assert parsed.status == 200
    assert parsed.user_agent == "Mozilla/5.0"
    assert parsed.line_no == 3


def test_parse_rejects_garbage():
    assert parse_line("not a log line") is None


# --- normalisation ------------------------------------------------------------

def test_normalize_decodes_double_encoding():
    assert normalize("..%252F..%252Fetc%252Fpasswd") == "../../etc/passwd"


# --- signature rules ----------------------------------------------------------

@pytest.mark.parametrize(
    "path, expected",
    [
        ("/products?id=42%27%20OR%20%271%27%3D%271", "SQLI"),
        ("/products?id=1%20UNION%20SELECT%20password%20FROM%20users", "SQLI"),
        ("/search?q=%3Cscript%3Ealert(1)%3C/script%3E", "XSS"),
        ("/download?file=..%2F..%2Fetc%2Fpasswd", "TRAVERSAL"),
        ("/ping?host=127.0.0.1%3Bwhoami", "CMDI"),
        ("/.env", "SENSITIVE_FILE"),
    ],
)
def test_signature_rules_detect_attacks(path, expected):
    assert expected in rule_ids(detect([entry(path)]))


@pytest.mark.parametrize(
    "path",
    [
        "/",
        "/products?page=2&id=5",
        "/search?q=organic+apples",
        "/static/js/app.js",
        "/blog/selecting-the-best-union-for-workers",
    ],
)
def test_benign_requests_raise_nothing(path):
    assert detect([entry(path)]) == []


def test_scanner_user_agent_reported_once_per_ip():
    entries = [entry(f"/page{i}", ua="sqlmap/1.8", seconds=i, line=i) for i in range(5)]
    findings = [f for f in detect(entries) if f.rule_id == "SCANNER_UA"]
    assert len(findings) == 1


# --- behavioural rules --------------------------------------------------------

def failed_logins(count, ip="203.0.113.150", step=10):
    return [
        entry("/login", ip=ip, status=401, method="POST", seconds=i * step, line=i + 1)
        for i in range(count)
    ]


def test_brute_force_detected_at_threshold():
    findings = detect(failed_logins(10), Config(brute_force_threshold=10))
    assert "BRUTE_FORCE" in rule_ids(findings)


def test_slow_attempts_outside_window_not_flagged():
    # 10 attempts, 2 minutes apart = 18 minutes, never 10 inside 5 minutes
    findings = detect(failed_logins(10, step=120), Config(brute_force_threshold=10))
    assert "BRUTE_FORCE" not in rule_ids(findings)


def test_successful_login_after_brute_force_is_flagged():
    entries = failed_logins(10) + [
        entry("/login", ip="203.0.113.150", status=200, method="POST", seconds=200, line=99)
    ]
    findings = detect(entries, Config(brute_force_threshold=10))
    assert "BRUTE_FORCE_SUCCESS" in rule_ids(findings)


def test_directory_scan_detected():
    entries = [entry(f"/x{i}", ip="203.0.113.99", status=404, seconds=i, line=i) for i in range(20)]
    assert "DIR_SCAN" in rule_ids(detect(entries, Config(scan_threshold=20)))


def test_filter_by_severity():
    findings = detect([entry("/.env"), entry("/search?q=<script>", line=2)])
    assert rule_ids(filter_by_severity(findings, "high")) == {"XSS"}


# --- reports ------------------------------------------------------------------

def test_html_report_escapes_attacker_payloads():
    findings = detect([entry("/search?q=<script>alert(1)</script>")])
    page = to_html(findings, summarize(findings, 1, 0))
    assert "<script>alert(1)" not in page
    assert "&lt;script&gt;" in page


def test_cli_on_sample_log(tmp_path):
    report = tmp_path / "report.json"
    code = main([str(SAMPLE_LOG), "--json", str(report), "--fail-on", "high"])
    assert code == 2  # the sample contains high-severity attacks
    assert report.read_text(encoding="utf-8").startswith("{")
