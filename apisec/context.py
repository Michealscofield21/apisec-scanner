from __future__ import annotations

from dataclasses import dataclass, field

import requests

from . import __version__

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
USER_AGENT = f"apisec-scanner/{__version__} (+security testing; authorized targets only)"


@dataclass
class ScanContext:
    session: requests.Session
    base_url: str
    operations: list = field(default_factory=list)
    token: str | None = None
    timeout: float = 10.0
    # Passed explicitly on every request: session.verify=False is silently overridden by
    # the REQUESTS_CA_BUNDLE / CURL_CA_BUNDLE environment variables, which would make
    # --insecure a no-op on machines that set them.
    verify: bool = True
    # Bookkeeping so a scan that could not reach the target is never reported as "clean".
    requests_sent: int = 0
    failures: int = 0
    last_error: str | None = None
    notes: list = field(default_factory=list)

    def request(self, method: str, url: str, headers: dict | None = None):
        """Send a request. Only safe (non-state-changing) methods are allowed.

        Returns None on a network error; the failure is counted in
        ``self.failures`` so callers can tell "no problem found" apart from
        "could not check".
        """
        method = method.upper()
        if method not in SAFE_METHODS:
            raise ValueError(f"apisec only sends safe methods, refused {method}")
        h = {"User-Agent": USER_AGENT}
        if headers:
            h.update(headers)
        self.requests_sent += 1
        try:
            return self.session.request(
                method, url, headers=h, timeout=self.timeout, allow_redirects=False,
                verify=self.verify,
            )
        except requests.RequestException as exc:
            self.failures += 1
            msg = str(exc)
            self.last_error = f"{type(exc).__name__}: {msg[:120]}" + ("..." if len(msg) > 120 else "")
            return None

    @property
    def origin(self) -> str:
        from urllib.parse import urlsplit

        parts = urlsplit(self.base_url)
        return f"{parts.scheme}://{parts.netloc}"
