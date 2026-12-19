"""End-to-end test: runs the real CLI against a real local HTTP server with
deliberately planted misconfigurations. This exercises the actual requests
library, socket I/O, and argument parsing instead of the FakeSession used in
the unit tests, so it catches anything mocks could hide.
"""
import base64
import hashlib
import hmac
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import yaml

from apisec.cli import main

WEAK_SECRET = "secret"


def _b64(obj) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()


def make_weak_jwt():
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {"sub": "user-a"}  # no exp on purpose
    h, p = _b64(header), _b64(payload)
    sig = base64.urlsafe_b64encode(
        hmac.new(WEAK_SECRET.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest()
    ).rstrip(b"=").decode()
    return f"{h}.{p}.{sig}"


class VulnerableHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass  # keep test output quiet

    def _send(self, status, body=b"", headers=None):
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        path = self.path

        if path == "/":
            # Deliberately missing hardening headers, leaks a version banner.
            self._send(200, b"ok", headers={"Server": "TestServer/1.0"})

        elif path == "/health":
            self._send(200, b"ok")

        elif path.startswith("/users/"):
            # Spec marks this as requiring auth; server ignores that (vulnerable).
            self._send(200, b'{"id": 1, "email": "victim@example.com"}')

        elif path.startswith("/orders/"):
            # BOLA: returns any order (its own content) regardless of whose token is used.
            auth = self.headers.get("Authorization", "")
            if auth.startswith("Bearer "):
                order_id = path.rsplit("/", 1)[1]
                self._send(200, json.dumps({"order_id": order_id}).encode())
            else:
                self._send(401, b"")

        elif path == "/actuator/env":
            self._send(200, b'{"secrets": "should not be public"}')

        elif path in ("/swagger.json", "/.env", "/debug"):
            self._send(404, b"not found")

        elif "apisec-probe" in path:
            self._send(500, b"Traceback (most recent call last):\n  File test.py")

        else:
            self._send(404, b"not found")

    def do_OPTIONS(self):
        self.do_GET()

    def do_HEAD(self):
        self._send(200)


@pytest.fixture(scope="module")
def live_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), VulnerableHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    yield f"http://127.0.0.1:{port}"
    server.shutdown()
    thread.join(timeout=2)


@pytest.fixture
def spec_file(tmp_path, live_server):
    spec = {
        "openapi": "3.0.3",
        "servers": [{"url": live_server}],
        "security": [{"bearerAuth": []}],
        "paths": {
            "/users/{id}": {"get": {"summary": "Get user"}},
            "/health": {"get": {"summary": "Health check", "security": []}},
            "/orders/{id}": {"get": {"summary": "Get order"}},
        },
    }
    path = tmp_path / "spec.yaml"
    path.write_text(yaml.safe_dump(spec))
    return str(path)


def test_full_scan_finds_all_planted_issues(tmp_path, spec_file, live_server):
    report_path = tmp_path / "report.md"
    json_path = tmp_path / "report.json"
    token_a = make_weak_jwt()
    token_b = make_weak_jwt()

    exit_code = main([
        "--spec", spec_file,
        "--out", str(report_path),
        "--json", str(json_path),
        "--token-a", token_a,
        "--token-b", token_b,
        "--object-id-a", "100",
        "--object-id-b", "200",
    ])

    payload = json.loads(json_path.read_text())
    checks_found = {f["check"] for f in payload["findings"]}

    # Every class of planted misconfiguration should be caught.
    assert "unauthenticated_access" in checks_found   # /users/{id} open with no auth
    assert "security_headers" in checks_found          # missing nosniff/HSTS, Server banner
    assert "exposed_endpoints" in checks_found          # /actuator/env public
    assert "verbose_errors" in checks_found             # stack trace leaked
    assert "bola" in checks_found                       # user A reads user B's order
    assert "jwt_weak_secret" in checks_found            # token signed with "secret"
    assert "jwt_missing_exp" in checks_found            # token has no exp claim

    # No false positives on endpoints that were never exposed.
    exposed_titles = [f["title"] for f in payload["findings"] if f["check"] == "exposed_endpoints"]
    assert not any("/.env" in t or "swagger" in t.lower() for t in exposed_titles)

    # fail-on=high should propagate a non-zero exit code when high findings exist.
    assert exit_code == 0  # default run has no --fail-on, so exit code stays 0


def test_fail_on_flag_returns_nonzero_when_high_findings_exist(tmp_path, spec_file):
    report_path = tmp_path / "report.md"
    exit_code = main([
        "--spec", spec_file,
        "--out", str(report_path),
        "--fail-on", "high",
    ])
    assert exit_code == 1


def test_clean_target_produces_no_bola_or_jwt_findings_when_flags_omitted(tmp_path, spec_file):
    report_path = tmp_path / "report.md"
    json_path = tmp_path / "report.json"
    exit_code = main([
        "--spec", spec_file,
        "--out", str(report_path),
        "--json", str(json_path),
    ])
    payload = json.loads(json_path.read_text())
    checks_found = {f["check"] for f in payload["findings"]}
    assert "bola" not in checks_found
    assert "jwt_weak_secret" not in checks_found
    assert exit_code == 0
