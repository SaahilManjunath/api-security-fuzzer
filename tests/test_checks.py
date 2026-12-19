"""Checks are tested against a fake client — no network needed."""
from fuzzer.checks import (check_idor, check_missing_auth,
                           check_security_headers, check_tampered_token,
                           check_type_confusion)
from fuzzer.client import BaselineRequest, FuzzClient, TargetNotAllowed

import pytest


class FakeResponse:
    def __init__(self, status_code=200, headers=None):
        self.status_code = status_code
        self.headers = headers or {}


class FakeClient:
    """Returns queued responses and records requests."""
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def request(self, method, url, headers=None, json=None):
        self.calls.append((method, url, headers or {}, json))
        return self.responses.pop(0) if self.responses else FakeResponse(404)


BASE = BaselineRequest("GET", "http://localhost/api/users/1",
                       {"Authorization": "Bearer abcdefgh1234"})


def test_missing_auth_flagged_when_endpoint_open():
    findings = check_missing_auth(FakeClient([FakeResponse(200)]), BASE)
    assert findings and findings[0].severity == "high"


def test_missing_auth_quiet_when_endpoint_protected():
    assert check_missing_auth(FakeClient([FakeResponse(401)]), BASE) == []


def test_tampered_token_flagged():
    findings = check_tampered_token(FakeClient([FakeResponse(200)]), BASE)
    assert findings and findings[0].check == "tampered-token"


def test_idor_flags_neighbouring_ids():
    client = FakeClient([FakeResponse(200), FakeResponse(404)])
    findings = check_idor(client, BASE)
    assert len(findings) == 1 and "2" in findings[0].title


def test_type_confusion_flags_500():
    baseline = BaselineRequest("POST", "http://localhost/api/profile",
                               {}, {"name": "Asha"})
    client = FakeClient([FakeResponse(500)])
    findings = check_type_confusion(client, baseline)
    assert findings and findings[0].evidence["field"] == "name"


def test_security_headers_reported():
    findings = check_security_headers(FakeClient([FakeResponse(200, {})]), BASE)
    assert len(findings) == 3


def test_allow_list_guard_blocks_unknown_host():
    client = FuzzClient(allowed_hosts={"localhost"})
    with pytest.raises(TargetNotAllowed):
        client.request("GET", "https://example.com/api")
