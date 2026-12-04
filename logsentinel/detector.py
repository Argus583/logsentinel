"""Detection engine: signature matching per request + behavioural rules per IP."""

from __future__ import annotations

import re
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Callable, Iterable

from .parser import LogEntry
from .rules import SEVERITY_ORDER, SIGNATURE_RULES, normalize

LOGIN_PATH = re.compile(r"/(login|signin|sign-in|auth|wp-login\.php|admin)\b", re.IGNORECASE)
MAX_EVIDENCE = 160


@dataclass(frozen=True)
class Finding:
    rule_id: str
    name: str
    severity: str
    mitre: str
    owasp: str
    ip: str
    line_no: int
    time: datetime
    evidence: str


@dataclass(frozen=True)
class Config:
    brute_force_threshold: int = 10
    brute_force_window: timedelta = timedelta(minutes=5)
    scan_threshold: int = 20
    scan_window: timedelta = timedelta(minutes=1)


def _truncate(text: str) -> str:
    return text if len(text) <= MAX_EVIDENCE else text[: MAX_EVIDENCE - 3] + "..."


def _signature_findings(entries: Iterable[LogEntry]) -> list[Finding]:
    findings = []
    seen_agents: set[tuple[str, str]] = set()
    for entry in entries:
        targets = {"path": normalize(entry.path), "user_agent": entry.user_agent.lower()}
        for rule in SIGNATURE_RULES:
            if rule.pattern.search(targets[rule.target]):
                if rule.target == "user_agent":
                    # A tool sends its user agent on every request: report it once per IP.
                    key = (entry.ip, entry.user_agent)
                    if key in seen_agents:
                        continue
                    seen_agents.add(key)
                evidence = entry.path if rule.target == "path" else entry.user_agent
                findings.append(
                    Finding(
                        rule_id=rule.id,
                        name=rule.name,
                        severity=rule.severity,
                        mitre=rule.mitre,
                        owasp=rule.owasp,
                        ip=entry.ip,
                        line_no=entry.line_no,
                        time=entry.time,
                        evidence=_truncate(f"{entry.method} {evidence}"),
                    )
                )
    return findings


def _sliding_window(
    entries: list[LogEntry],
    predicate: Callable[[LogEntry], bool],
    threshold: int,
    window: timedelta,
    template: dict,
    label: str,
) -> list[Finding]:
    """Raise one finding each time an IP reaches `threshold` matching events inside `window`."""
    windows: dict[str, deque] = defaultdict(deque)
    findings = []
    minutes = int(window.total_seconds() // 60) or 1
    for entry in entries:
        if not predicate(entry):
            continue
        events = windows[entry.ip]
        events.append(entry.time)
        while events and entry.time - events[0] > window:
            events.popleft()
        if len(events) >= threshold:
            findings.append(
                Finding(
                    ip=entry.ip,
                    line_no=entry.line_no,
                    time=entry.time,
                    evidence=f"{len(events)} {label} within {minutes} min",
                    **template,
                )
            )
            events.clear()  # start counting again so one burst gives one alert
    return findings


def _login_after_brute_force(entries: list[LogEntry], brute_force: list[Finding]) -> list[Finding]:
    """A successful login from an IP that was brute-forcing = possible account compromise."""
    first_alert: dict[str, datetime] = {}
    for finding in brute_force:
        first_alert.setdefault(finding.ip, finding.time)
    findings = []
    for entry in entries:
        alert_time = first_alert.get(entry.ip)
        if (
            alert_time is not None
            and entry.time >= alert_time
            and entry.method == "POST"
            and entry.status in (200, 302)
            and LOGIN_PATH.search(entry.path)
        ):
            findings.append(
                Finding(
                    rule_id="BRUTE_FORCE_SUCCESS",
                    name="Successful login after brute force (possible account compromise)",
                    severity="high",
                    mitre="T1078",
                    owasp="A07:2021 Identification and Authentication Failures",
                    ip=entry.ip,
                    line_no=entry.line_no,
                    time=entry.time,
                    evidence=_truncate(f"{entry.method} {entry.path} -> {entry.status}"),
                )
            )
            del first_alert[entry.ip]  # one alert per attack
    return findings


def detect(entries: list[LogEntry], config: Config = Config()) -> list[Finding]:
    """Run all rules and return findings sorted by time."""
    ordered = sorted(entries, key=lambda e: (e.time, e.line_no))
    findings = _signature_findings(ordered)

    brute_force = _sliding_window(
        ordered,
        predicate=lambda e: e.method == "POST"
        and e.status in (401, 403)
        and bool(LOGIN_PATH.search(e.path)),
        threshold=config.brute_force_threshold,
        window=config.brute_force_window,
        template=dict(
            rule_id="BRUTE_FORCE",
            name="Brute-force login attempts",
            severity="high",
            mitre="T1110",
            owasp="A07:2021 Identification and Authentication Failures",
        ),
        label="failed logins",
    )
    findings += brute_force
    findings += _login_after_brute_force(ordered, brute_force)

    findings += _sliding_window(
        ordered,
        predicate=lambda e: e.status == 404,
        threshold=config.scan_threshold,
        window=config.scan_window,
        template=dict(
            rule_id="DIR_SCAN",
            name="Directory / content scanning",
            severity="medium",
            mitre="T1595.003",
            owasp="A05:2021 Security Misconfiguration",
        ),
        label="404 responses",
    )

    findings.sort(key=lambda f: (f.time, f.line_no))
    return findings


def filter_by_severity(findings: list[Finding], minimum: str) -> list[Finding]:
    level = SEVERITY_ORDER[minimum]
    return [f for f in findings if SEVERITY_ORDER[f.severity] >= level]
