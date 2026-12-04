"""Command-line interface: python -m logsentinel <access.log> [options]"""

from __future__ import annotations

import argparse
import sys
from datetime import timedelta

from .detector import Config, detect, filter_by_severity
from .parser import parse_file
from .report import summarize, to_console, to_html, to_json
from .rules import SEVERITY_ORDER


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="logsentinel",
        description="Detect web attacks (SQLi, XSS, path traversal, brute force, scanning) in access logs.",
    )
    parser.add_argument("logfile", help="Nginx/Apache access log in Combined Log Format")
    parser.add_argument("--json", metavar="FILE", help="write findings as JSON")
    parser.add_argument("--html", metavar="FILE", help="write an HTML report")
    parser.add_argument(
        "--min-severity", choices=SEVERITY_ORDER, default="low", help="hide findings below this level"
    )
    parser.add_argument("--brute-force-threshold", type=int, default=10, help="failed logins per IP (default 10)")
    parser.add_argument("--brute-force-window", type=int, default=5, help="minutes (default 5)")
    parser.add_argument("--scan-threshold", type=int, default=20, help="404 responses per IP (default 20)")
    parser.add_argument("--scan-window", type=int, default=1, help="minutes (default 1)")
    parser.add_argument(
        "--fail-on",
        choices=SEVERITY_ORDER,
        help="exit with code 2 if any finding has this severity or higher (useful in CI)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    config = Config(
        brute_force_threshold=args.brute_force_threshold,
        brute_force_window=timedelta(minutes=args.brute_force_window),
        scan_threshold=args.scan_threshold,
        scan_window=timedelta(minutes=args.scan_window),
    )

    try:
        entries, skipped = parse_file(args.logfile)
    except OSError as error:
        print(f"error: cannot read {args.logfile}: {error}", file=sys.stderr)
        return 1

    findings = filter_by_severity(detect(entries, config), args.min_severity)
    summary = summarize(findings, len(entries), skipped)
    print(to_console(findings, summary))

    if args.json:
        with open(args.json, "w", encoding="utf-8") as handle:
            handle.write(to_json(findings, summary))
        print(f"\nJSON report saved to {args.json}")
    if args.html:
        with open(args.html, "w", encoding="utf-8") as handle:
            handle.write(to_html(findings, summary))
        print(f"HTML report saved to {args.html}")

    if args.fail_on and filter_by_severity(findings, args.fail_on):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
