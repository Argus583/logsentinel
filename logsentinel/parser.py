"""Parser for Nginx / Apache access logs in the Combined Log Format."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from typing import Optional

# 203.0.113.7 - - [04/Dec/2026:10:15:32 +0600] "GET /index.html HTTP/1.1" 200 512 "-" "Mozilla/5.0"
LOG_PATTERN = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<path>\S+) (?P<protocol>[^"]+)" '
    r'(?P<status>\d{3}) (?P<size>\d+|-)'
    r'(?: "(?P<referrer>[^"]*)" "(?P<user_agent>[^"]*)")?'
)
TIME_FORMAT = "%d/%b/%Y:%H:%M:%S %z"


@dataclass(frozen=True)
class LogEntry:
    line_no: int
    ip: str
    time: datetime
    method: str
    path: str
    status: int
    size: int
    user_agent: str


def parse_line(line: str, line_no: int = 0) -> Optional[LogEntry]:
    """Parse one log line. Returns None for lines that do not match the format."""
    match = LOG_PATTERN.match(line.strip())
    if not match:
        return None
    try:
        timestamp = datetime.strptime(match["time"], TIME_FORMAT)
    except ValueError:
        return None
    size = 0 if match["size"] == "-" else int(match["size"])
    return LogEntry(
        line_no=line_no,
        ip=match["ip"],
        time=timestamp,
        method=match["method"],
        path=match["path"],
        status=int(match["status"]),
        size=size,
        user_agent=match["user_agent"] or "",
    )


def parse_file(path: str) -> tuple[list[LogEntry], int]:
    """Parse a whole log file. Returns (entries, number_of_skipped_lines)."""
    entries: list[LogEntry] = []
    skipped = 0
    with open(path, encoding="utf-8", errors="replace") as handle:
        for line_no, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            entry = parse_line(line, line_no)
            if entry is None:
                skipped += 1
            else:
                entries.append(entry)
    return entries, skipped
