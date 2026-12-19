"""Command-line entry point.

Example (against a local test server you own):
    python -m fuzzer --url http://localhost:8000/api/users/1 \
        --allow-host localhost --header "Authorization: Bearer <token>"
"""
from __future__ import annotations

import argparse
import json
import sys

from .checks import ALL_CHECKS
from .client import BaselineRequest, FuzzClient, TargetNotAllowed
from .report import to_json, to_markdown


def parse_headers(pairs: list[str]) -> dict:
    headers = {}
    for pair in pairs:
        if ":" not in pair:
            raise SystemExit(f"Bad header (expected 'Name: value'): {pair}")
        name, value = pair.split(":", 1)
        headers[name.strip()] = value.strip()
    return headers


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="api-fuzzer",
        description="Fuzz one API endpoint for common auth/validation flaws. "
                    "Authorised testing only.")
    parser.add_argument("--url", required=True, help="Full URL of the endpoint")
    parser.add_argument("--method", default="GET")
    parser.add_argument("--allow-host", action="append", required=True,
                        help="Host you are authorised to test (repeatable)")
    parser.add_argument("--header", action="append", default=[],
                        help="'Name: value' (repeatable)")
    parser.add_argument("--json", help="JSON request body, e.g. '{\"name\": \"x\"}'")
    parser.add_argument("--format", choices=["markdown", "json"], default="markdown")
    parser.add_argument("--out", help="Write report to this file instead of stdout")
    args = parser.parse_args(argv)

    baseline = BaselineRequest(
        method=args.method.upper(), url=args.url,
        headers=parse_headers(args.header),
        json=json.loads(args.json) if args.json else None)
    client = FuzzClient(allowed_hosts=set(args.allow_host))

    try:
        findings = []
        for check in ALL_CHECKS:
            findings.extend(check(client, baseline))
    except TargetNotAllowed as exc:
        print(f"Refusing to run: {exc}", file=sys.stderr)
        return 2

    render = to_json if args.format == "json" else to_markdown
    report = render(findings, args.url, client.request_count)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(report)
        print(f"Report written to {args.out} "
              f"({len(findings)} findings, {client.request_count} requests)")
    else:
        print(report)
    return 1 if any(f.severity in ("high", "medium") for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
