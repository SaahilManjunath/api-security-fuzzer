"""Render findings as JSON (for tooling) and Markdown (for humans)."""
from __future__ import annotations

import json
from collections import Counter

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


def sort_findings(findings):
    return sorted(findings, key=lambda f: SEVERITY_ORDER.get(f.severity, 4))


def to_json(findings, target: str, requests_sent: int) -> str:
    counts = Counter(f.severity for f in findings)
    return json.dumps({
        "target": target,
        "requests_sent": requests_sent,
        "summary": dict(counts),
        "findings": [
            {"check": f.check, "severity": f.severity, "title": f.title,
             "detail": f.detail, "evidence": f.evidence}
            for f in sort_findings(findings)
        ],
    }, indent=2)


def to_markdown(findings, target: str, requests_sent: int) -> str:
    lines = [f"# API Fuzz Report — {target}", "",
             f"Requests sent: {requests_sent} · Findings: {len(findings)}", ""]
    if not findings:
        lines.append("No findings. That is not proof of security — it means "
                     "these checks found nothing on this endpoint.")
    for f in sort_findings(findings):
        lines += [f"## [{f.severity.upper()}] {f.title}",
                  f"- Check: `{f.check}`", f"- {f.detail}",
                  f"- Evidence: `{json.dumps(f.evidence)}`", ""]
    return "\n".join(lines)
