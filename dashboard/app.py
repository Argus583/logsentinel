"""SIEM Dashboard — Flask web interface for LogSentinel."""

from __future__ import annotations

import os
import sys
import tempfile

from flask import Flask, redirect, render_template, request, url_for

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from logsentinel.detector import detect
from logsentinel.parser import parse_file
from logsentinel.report import summarize

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/analyze", methods=["POST"])
def analyze():
    if "logfile" not in request.files:
        return redirect(url_for("index"))
    file = request.files["logfile"]
    if not file.filename:
        return redirect(url_for("index"))

    with tempfile.NamedTemporaryFile(delete=False, suffix=".log") as tmp:
        file.save(tmp.name)
        tmp_path = tmp.name

    try:
        entries, skipped = parse_file(tmp_path)
        findings = detect(entries)
        summary = summarize(findings, len(entries), skipped)
    finally:
        os.unlink(tmp_path)

    findings_data = [
        {
            "severity": f.severity,
            "time": f.time.strftime("%Y-%m-%d %H:%M:%S"),
            "ip": f.ip,
            "name": f.name,
            "rule_id": f.rule_id,
            "mitre": f.mitre,
            "owasp": f.owasp,
            "line_no": f.line_no,
            "evidence": f.evidence,
        }
        for f in findings
    ]

    return render_template(
        "results.html",
        filename=file.filename,
        summary=summary,
        findings=findings_data,
    )


if __name__ == "__main__":
    app.run(debug=True, port=5000)
