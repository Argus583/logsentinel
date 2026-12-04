"""Signature rules for common web attacks (OWASP Top 10) mapped to MITRE ATT&CK."""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import unquote_plus

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3}


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    severity: str
    mitre: str
    owasp: str
    target: str  # "path" or "user_agent"
    pattern: re.Pattern


def normalize(value: str, max_rounds: int = 3) -> str:
    """URL-decode repeatedly (attackers double-encode payloads) and lowercase."""
    current = value
    for _ in range(max_rounds):
        decoded = unquote_plus(current)
        if decoded == current:
            break
        current = decoded
    return current.lower()


SIGNATURE_RULES: list[Rule] = [
    Rule(
        id="SQLI",
        name="SQL injection attempt",
        severity="high",
        mitre="T1190",
        owasp="A03:2021 Injection",
        target="path",
        pattern=re.compile(
            r"(\bunion\b.+\bselect\b"
            r"|'\s*or\s*'?\d*'?\s*=\s*'?\d*"
            r"|\bor\s+\d+\s*=\s*\d+"
            r"|\bsleep\s*\(\s*\d+\s*\)"
            r"|\bbenchmark\s*\("
            r"|information_schema"
            r"|;\s*drop\s+table)"
        ),
    ),
    Rule(
        id="XSS",
        name="Cross-site scripting attempt",
        severity="high",
        mitre="T1190",
        owasp="A03:2021 Injection",
        target="path",
        pattern=re.compile(
            r"(<script|javascript:|\bon(error|load|mouseover|focus)\s*=|<svg|<img[^>]+src|alert\s*\()"
        ),
    ),
    Rule(
        id="TRAVERSAL",
        name="Path traversal / local file inclusion",
        severity="high",
        mitre="T1190",
        owasp="A01:2021 Broken Access Control",
        target="path",
        pattern=re.compile(r"(\.\./|\.\.\\|/etc/passwd|/etc/shadow|/proc/self/|c:\\windows)"),
    ),
    Rule(
        id="CMDI",
        name="OS command injection attempt",
        severity="high",
        mitre="T1190",
        owasp="A03:2021 Injection",
        target="path",
        pattern=re.compile(
            # ";", "|", "||" or "&&" before a shell command. A single "&" is excluded
            # because it separates normal query parameters (?page=2&id=5).
            r"((;|\|\|?|&&)\s*(cat|ls|id|whoami|uname|wget|curl|nc|bash|sh)\b|`[^`]+`|\$\([^)]+\))"
        ),
    ),
    Rule(
        id="SENSITIVE_FILE",
        name="Probe for sensitive files",
        severity="medium",
        mitre="T1595.003",
        owasp="A05:2021 Security Misconfiguration",
        target="path",
        pattern=re.compile(
            r"(/\.env\b|/\.git/|/wp-config\.php|/\.htaccess|/phpmyadmin|/server-status"
            r"|\.(bak|sql|old|swp)(\?|$))"
        ),
    ),
    Rule(
        id="SCANNER_UA",
        name="Known attack tool user agent",
        severity="medium",
        mitre="T1595",
        owasp="-",
        target="user_agent",
        pattern=re.compile(
            r"(sqlmap|nikto|nmap|masscan|wpscan|dirbuster|gobuster|ffuf|nuclei|acunetix|zgrab|hydra)"
        ),
    ),
]
