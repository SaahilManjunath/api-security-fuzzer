"""Thin HTTP client wrapper with a safety guard: the fuzzer refuses to run
against hosts that are not explicitly allow-listed by the operator."""
from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlparse

import requests


@dataclass
class BaselineRequest:
    method: str
    url: str
    headers: dict
    json: dict | None = None


class TargetNotAllowed(Exception):
    pass


class FuzzClient:
    def __init__(self, allowed_hosts: set[str], timeout: float = 10.0):
        self.allowed_hosts = {h.lower() for h in allowed_hosts}
        self.timeout = timeout
        self.session = requests.Session()
        self.request_count = 0

    def _guard(self, url: str) -> None:
        host = (urlparse(url).hostname or "").lower()
        if host not in self.allowed_hosts:
            raise TargetNotAllowed(
                f"Host '{host}' is not in the allow-list. Pass --allow-host "
                f"{host} only if you own this target or have written "
                "permission to test it.")

    def request(self, method, url, headers=None, json=None):
        self._guard(url)
        self.request_count += 1
        try:
            return self.session.request(method, url, headers=headers or {},
                                        json=json, timeout=self.timeout,
                                        allow_redirects=False)
        except requests.RequestException:
            return None
