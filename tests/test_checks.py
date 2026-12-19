from apisec.checks import (
    check_cors,
    check_exposed_endpoints,
    check_security_headers,
    check_unauthenticated_access,
    check_verbose_errors,
)
from apisec.context import ScanContext
from apisec.models import at_least


class FakeResponse:
    def __init__(self, status=200, headers=None, text=""):
        self.status_code = status
        self.headers = headers or {}
        self.text = text


class FakeSession:
    """Routes (method, url) -> handler(headers) returning a FakeResponse."""

    def __init__(self, handler):
        self.handler = handler
        self.calls = []

    def request(self, method, url, headers=None, **kwargs):
        self.calls.append((method, url))
        return self.handler(method, url, headers or {})


def make_ctx(handler, ops=None, base="https://api.test"):
    return ScanContext(session=FakeSession(handler), base_url=base, operations=ops or [])


def default_404(method, url, headers):
    return FakeResponse(404)


def test_unauth_access_flags_protected_endpoint_that_returns_200():
    ops = [{"method": "GET", "path": "/users/{id}", "security": [{"bearer": []}], "operation": {}}]
    ctx = make_ctx(lambda m, u, h: FakeResponse(200), ops)
    findings = check_unauthenticated_access(ctx)
    assert len(findings) == 1
    assert findings[0].severity == "high"
    assert "/users/1" in findings[0].evidence["url"]


def test_unauth_access_ignores_protected_endpoint_that_returns_401():
    ops = [{"method": "GET", "path": "/users/{id}", "security": [{"bearer": []}], "operation": {}}]
    ctx = make_ctx(lambda m, u, h: FakeResponse(401), ops)
    assert check_unauthenticated_access(ctx) == []


def test_unauth_access_skips_public_operations():
    ops = [{"method": "GET", "path": "/health", "security": [], "operation": {}}]
    ctx = make_ctx(lambda m, u, h: FakeResponse(200), ops)
    assert check_unauthenticated_access(ctx) == []


def test_missing_nosniff_header_is_reported():
    ctx = make_ctx(lambda m, u, h: FakeResponse(200, headers={}))
    titles = [f.title for f in check_security_headers(ctx)]
    assert any("X-Content-Type-Options" in t for t in titles)


def test_server_banner_reported_as_info():
    ctx = make_ctx(lambda m, u, h: FakeResponse(200, headers={"Server": "nginx/1.2"}))
    findings = [f for f in check_security_headers(ctx) if f.evidence.get("server")]
    assert findings and findings[0].severity == "info"


def test_cors_reflection_with_credentials_is_high():
    def handler(m, u, h):
        return FakeResponse(200, headers={
            "Access-Control-Allow-Origin": h["Origin"],
            "Access-Control-Allow-Credentials": "true",
        })
    findings = check_cors(make_ctx(handler))
    assert findings[0].severity == "high"


def test_cors_strict_policy_produces_no_findings():
    allowed = {"Access-Control-Allow-Origin": "https://app.test"}
    ctx = make_ctx(lambda m, u, h: FakeResponse(200, headers=allowed))
    assert check_cors(ctx) == []


def test_exposed_actuator_env_is_high():
    def handler(m, u, h):
        return FakeResponse(200) if u.endswith("/actuator/env") else FakeResponse(404)
    findings = check_exposed_endpoints(make_ctx(handler))
    assert len(findings) == 1
    assert findings[0].severity == "high"


def test_exposed_checks_use_origin_not_base_path():
    def handler(m, u, h):
        return FakeResponse(404)
    ctx = make_ctx(handler, base="https://api.test/v1/service")
    check_exposed_endpoints(ctx)
    urls = [u for _, u in ctx.session.calls]
    assert "https://api.test/actuator/env" in urls


def test_oracle_error_codes_are_detected_regardless_of_leading_digit():
    # Real Oracle codes are zero-padded to 5 digits and don't all start with
    # a literal '0' after the dash (e.g. ORA-12899, ORA-65535).
    for code in ("ORA-00001", "ORA-01017", "ORA-12899", "ORA-65535"):
        ctx = make_ctx(lambda m, u, h, c=code: FakeResponse(500, text=f"Error: {c}"))
        findings = check_verbose_errors(ctx)
        assert findings, f"{code} should have been detected"


def test_verbose_error_with_stack_trace_is_medium():
    body = "Traceback (most recent call last):\n  File app.py"
    findings = check_verbose_errors(make_ctx(lambda m, u, h: FakeResponse(500, text=body)))
    assert findings[0].severity == "medium"


def test_security_headers_handles_unreachable_target_gracefully():
    ctx = make_ctx(lambda m, u, h: None)  # simulates ctx.request() swallowing a connection error
    assert check_security_headers(ctx) == []


def test_cors_handles_unreachable_target_gracefully():
    ctx = make_ctx(lambda m, u, h: None)
    assert check_cors(ctx) == []


def test_verbose_errors_handles_unreachable_target_gracefully():
    ctx = make_ctx(lambda m, u, h: None)
    assert check_verbose_errors(ctx) == []


def test_cors_reflected_origin_without_credentials_is_medium():
    ctx = make_ctx(lambda m, u, h: FakeResponse(200, headers={
        "Access-Control-Allow-Origin": h["Origin"],
    }))
    findings = check_cors(ctx)
    assert len(findings) == 1
    assert findings[0].severity == "medium"
    assert findings[0].check == "cors"


def test_cors_wildcard_with_credentials_is_medium():
    ctx = make_ctx(lambda m, u, h: FakeResponse(200, headers={
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Credentials": "true",
    }))
    findings = check_cors(ctx)
    assert len(findings) == 1
    assert findings[0].severity == "medium"


def test_cors_wildcard_without_credentials_is_not_flagged():
    ctx = make_ctx(lambda m, u, h: FakeResponse(200, headers={
        "Access-Control-Allow-Origin": "*",
    }))
    assert check_cors(ctx) == []


def test_run_checks_aggregates_every_check():
    from apisec.checks import run_checks
    # A server that is open everywhere should trip several checks at once.
    ops = [{"method": "GET", "path": "/users/{id}", "security": [{"bearer": []}], "operation": {}}]

    def handler(m, u, h):
        body = '{"secrets": "x"}' if u.endswith("/actuator/env") else "generic page"
        return FakeResponse(200, headers={}, text=body)

    ctx = make_ctx(handler, ops)
    findings = run_checks(ctx)
    checks_seen = {f.check for f in findings}
    assert "unauthenticated_access" in checks_seen
    assert "security_headers" in checks_seen
    assert "exposed_endpoints" in checks_seen  # /actuator/env differs from the generic page


def test_context_refuses_unsafe_methods():
    ctx = make_ctx(default_404)
    try:
        ctx.request("DELETE", "https://api.test/users/1")
    except ValueError:
        return
    raise AssertionError("DELETE should be refused")


def test_severity_threshold():
    assert at_least("high", "medium")
    assert not at_least("low", "medium")


# --- regression: catch-all servers must not produce exposed-endpoint false positives ---

def test_catch_all_server_does_not_flag_exposed_endpoints():
    ctx = make_ctx(lambda m, u, h: FakeResponse(200, text="<html>single page app</html>"))
    assert check_exposed_endpoints(ctx) == []


def test_catch_all_server_that_echoes_the_path_is_still_ignored():
    ctx = make_ctx(lambda m, u, h: FakeResponse(200, text=f"Page {u.split('.test', 1)[1]} loaded"))
    assert check_exposed_endpoints(ctx) == []


def test_real_exposure_is_still_found_behind_a_catch_all():
    def handler(m, u, h):
        if u.endswith("/.env"):
            return FakeResponse(200, text="DB_PASSWORD=hunter2\nAPI_KEY=abc123\nSECRET=xyz")
        return FakeResponse(200, text="<html>single page app</html>")
    findings = check_exposed_endpoints(make_ctx(handler))
    assert [f.endpoint for f in findings] == ["GET /.env"]
    assert findings[0].severity == "high"


def test_unreachable_baseline_does_not_suppress_findings():
    def handler(m, u, h):
        return FakeResponse(200, text="x") if u.endswith("/actuator/env") else FakeResponse(404)
    assert len(check_exposed_endpoints(make_ctx(handler))) == 1
