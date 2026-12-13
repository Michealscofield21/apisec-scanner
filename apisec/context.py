from __future__ import annotations

from dataclasses import dataclass, field

import requests

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
USER_AGENT = "apisec-scanner/0.1 (+security testing; authorized targets only)"


@dataclass
class ScanContext:
    session: requests.Session
    base_url: str
    operations: list = field(default_factory=list)
    token: str | None = None
    timeout: float = 10.0

    def request(self, method: str, url: str, headers: dict | None = None):
        """Send a request. Only safe (non-state-changing) methods are allowed."""
        method = method.upper()
        if method not in SAFE_METHODS:
            raise ValueError(f"apisec only sends safe methods, refused {method}")
        h = {"User-Agent": USER_AGENT}
        if headers:
            h.update(headers)
        try:
            return self.session.request(
                method, url, headers=h, timeout=self.timeout, allow_redirects=False
            )
        except requests.RequestException:
            return None

    @property
    def origin(self) -> str:
        from urllib.parse import urlsplit

        parts = urlsplit(self.base_url)
        return f"{parts.scheme}://{parts.netloc}"
