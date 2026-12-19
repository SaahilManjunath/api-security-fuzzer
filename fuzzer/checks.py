"""Individual security checks. Each check mutates one thing from the baseline
request and compares the response, so a finding points at a specific weakness
instead of a pile of noise."""
from __future__ import annotations

import copy
import re
from dataclasses import dataclass, field


@dataclass
class Finding:
    check: str
    severity: str  # info | low | medium | high
    title: str
    detail: str
    evidence: dict = field(default_factory=dict)


def _status(resp):
    return resp.status_code if resp is not None else None


def check_missing_auth(client, baseline):
    """Replay the request with no Authorization header. A 2xx here means the
    endpoint does not actually require authentication."""
    if "authorization" not in {k.lower() for k in baseline.headers}:
        return []
    headers = {k: v for k, v in baseline.headers.items() if k.lower() != "authorization"}
    resp = client.request(baseline.method, baseline.url, headers=headers, json=baseline.json)
    if resp is not None and 200 <= resp.status_code < 300:
        return [Finding("missing-auth", "high",
                        "Endpoint responds without authentication",
                        "Request succeeded with the Authorization header removed.",
                        {"status": resp.status_code})]
    return []


def check_tampered_token(client, baseline):
    """Flip characters in the bearer token. Accepting a tampered token means
    signature/expiry validation is broken."""
    auth = next((v for k, v in baseline.headers.items() if k.lower() == "authorization"), None)
    if not auth or " " not in auth:
        return []
    scheme, token = auth.split(" ", 1)
    if len(token) < 8:
        return []
    tampered = token[:-4] + ("AAAA" if not token.endswith("AAAA") else "BBBB")
    headers = dict(baseline.headers)
    for k in headers:
        if k.lower() == "authorization":
            headers[k] = f"{scheme} {tampered}"
    resp = client.request(baseline.method, baseline.url, headers=headers, json=baseline.json)
    if resp is not None and 200 <= resp.status_code < 300:
        return [Finding("tampered-token", "high",
                        "Tampered token accepted",
                        "Request succeeded with a modified bearer token.",
                        {"status": resp.status_code})]
    return []


_ID_RE = re.compile(r"(?<=/)(\d+)(?=/|$)")


def check_idor(client, baseline):
    """Increment numeric IDs in the URL path. If a neighbouring ID returns
    another record with 2xx, object-level authorisation is likely missing."""
    match = _ID_RE.search(baseline.url)
    if not match:
        return []
    original = int(match.group(1))
    findings = []
    for candidate in (original + 1, original - 1):
        if candidate < 0:
            continue
        url = baseline.url[:match.start(1)] + str(candidate) + baseline.url[match.end(1):]
        resp = client.request(baseline.method, url, headers=baseline.headers, json=baseline.json)
        if resp is not None and 200 <= resp.status_code < 300:
            findings.append(Finding(
                "idor", "medium",
                f"Neighbouring object ID {candidate} accessible",
                "Changing the object ID in the URL returned a successful "
                "response. Verify this record belongs to the test account.",
                {"url": url, "status": resp.status_code}))
    return findings


def check_method_tampering(client, baseline):
    """Try verbs the endpoint was not documented for. Unexpected 2xx on
    PUT/PATCH/DELETE against a read endpoint is a red flag."""
    findings = []
    for method in ("PUT", "PATCH", "DELETE"):
        if method == baseline.method.upper():
            continue
        resp = client.request(method, baseline.url, headers=baseline.headers, json=baseline.json)
        if resp is not None and 200 <= resp.status_code < 300:
            findings.append(Finding(
                "method-tampering", "medium",
                f"Undocumented method {method} succeeded",
                f"{method} returned {resp.status_code} on an endpoint "
                f"documented for {baseline.method}.",
                {"method": method, "status": resp.status_code}))
    return findings


_TYPE_CONFUSION = [None, True, 0, -1, "", "A" * 512, [], {}, 1e308]


def check_type_confusion(client, baseline):
    """Send wrong-typed values for each JSON field. 5xx responses mean the
    server is not validating input types."""
    if not isinstance(baseline.json, dict) or not baseline.json:
        return []
    findings = []
    for key in baseline.json:
        for value in _TYPE_CONFUSION:
            payload = copy.deepcopy(baseline.json)
            payload[key] = value
            resp = client.request(baseline.method, baseline.url,
                                  headers=baseline.headers, json=payload)
            if resp is not None and resp.status_code >= 500:
                findings.append(Finding(
                    "type-confusion", "low",
                    f"Field '{key}' crashes server with {type(value).__name__} value",
                    "Server returned 5xx instead of a validation error.",
                    {"field": key, "value_type": type(value).__name__,
                     "status": resp.status_code}))
                break  # one finding per field is enough
    return findings


SECURITY_HEADERS = {
    "strict-transport-security": "HSTS not set",
    "x-content-type-options": "X-Content-Type-Options not set",
    "cache-control": "Cache-Control not set on API response",
}


def check_security_headers(client, baseline):
    resp = client.request(baseline.method, baseline.url,
                          headers=baseline.headers, json=baseline.json)
    if resp is None:
        return []
    present = {k.lower() for k in resp.headers}
    return [Finding("security-headers", "info", title,
                    "Missing response header on API endpoint.",
                    {"header": header})
            for header, title in SECURITY_HEADERS.items() if header not in present]


ALL_CHECKS = [
    check_missing_auth,
    check_tampered_token,
    check_idor,
    check_method_tampering,
    check_type_confusion,
    check_security_headers,
]
