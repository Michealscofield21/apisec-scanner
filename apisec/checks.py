import uuid
from urllib.parse import urlsplit

from .models import Finding
from .spec import fill_path
from .util import same_content

OWASP_AUTH = "API2:2023 Broken Authentication"
OWASP_MISCONF = "API8:2023 Security Misconfiguration"
OWASP_INVENTORY = "API9:2023 Improper Inventory Management"

EXPOSED_PATHS = [
    ("/swagger.json", "medium", "API documentation exposed"),
    ("/openapi.json", "medium", "API documentation exposed"),
    ("/v3/api-docs", "medium", "API documentation exposed"),
    ("/swagger-ui.html", "low", "Swagger UI exposed"),
    ("/actuator", "medium", "Spring Boot actuator index exposed"),
    ("/actuator/env", "high", "Spring Boot environment dump exposed"),
    ("/actuator/heapdump", "high", "Spring Boot heap dump exposed"),
    ("/debug", "high", "Debug endpoint exposed"),
    ("/.env", "high", "Environment file exposed"),
]

ERROR_MARKERS = [
    "Traceback (most recent call last)",
    "java.lang.",
    "Stacktrace",
    "stack trace",
    "SQLSTATE",
    "ORA-",  # Oracle error codes aren't all zero-prefixed (e.g. ORA-12899); match the family instead
]

ORIGIN_PROBE = "https://apisec-probe.example"


def check_unauthenticated_access(ctx):
    """Protected operations should reject requests that carry no credentials."""
    findings = []
    for op in ctx.operations:
        if op["method"] != "GET" or not op["security"]:
            continue
        url = ctx.base_url + fill_path(op["path"])
        resp = ctx.request("GET", url)
        if resp is not None and 200 <= resp.status_code < 300:
            findings.append(Finding(
                check="unauthenticated_access",
                title="Protected endpoint accessible without credentials",
                severity="high",
                owasp=OWASP_AUTH,
                endpoint=f"GET {op['path']}",
                detail="The spec declares security for this operation, but an unauthenticated "
                       "request returned a success response.",
                evidence={"url": url, "status": resp.status_code},
            ))
    return findings


def check_security_headers(ctx):
    """Check the base URL response for common missing hardening headers."""
    findings = []
    resp = ctx.request("GET", ctx.base_url)
    if resp is None:
        return findings
    headers = {k.lower(): v for k, v in resp.headers.items()}
    endpoint = "GET " + (urlsplit(ctx.base_url).path or "/")

    if headers.get("x-content-type-options", "").lower() != "nosniff":
        findings.append(Finding(
            check="security_headers",
            title="Missing X-Content-Type-Options: nosniff",
            severity="low",
            owasp=OWASP_MISCONF,
            endpoint=endpoint,
            detail="Browsers may MIME-sniff API responses, which can enable content-type confusion.",
            evidence={"header_present": headers.get("x-content-type-options")},
        ))

    if urlsplit(ctx.base_url).scheme.lower() == "https" and "strict-transport-security" not in headers:
        findings.append(Finding(
            check="security_headers",
            title="Missing Strict-Transport-Security header",
            severity="low",
            owasp=OWASP_MISCONF,
            endpoint=endpoint,
            detail="HSTS is not set, so clients may downgrade to HTTP on first contact.",
            evidence={},
        ))

    for name in ("server", "x-powered-by"):
        if name in headers:
            findings.append(Finding(
                check="security_headers",
                title=f"Technology disclosed in '{name}' header",
                severity="info",
                owasp=OWASP_MISCONF,
                endpoint=endpoint,
                detail="Version or framework details help attackers pick known exploits.",
                evidence={name: headers[name]},
            ))
    return findings


def check_cors(ctx):
    """Reflecting arbitrary origins, especially with credentials, enables cross-origin data theft."""
    findings = []
    resp = ctx.request("GET", ctx.base_url, headers={"Origin": ORIGIN_PROBE})
    if resp is None:
        return findings
    headers = {k.lower(): v for k, v in resp.headers.items()}
    acao = headers.get("access-control-allow-origin")
    creds = headers.get("access-control-allow-credentials", "").lower() == "true"
    endpoint = "CORS on base URL"

    if acao == ORIGIN_PROBE and creds:
        findings.append(Finding(
            check="cors",
            title="Arbitrary origin reflected with credentials allowed",
            severity="high",
            owasp=OWASP_MISCONF,
            endpoint=endpoint,
            detail="The server echoes an attacker-controlled Origin and allows credentials, "
                   "so a malicious site can read authenticated responses.",
            evidence={"access-control-allow-origin": acao, "access-control-allow-credentials": "true"},
        ))
    elif acao == ORIGIN_PROBE:
        findings.append(Finding(
            check="cors",
            title="Arbitrary origin reflected in CORS policy",
            severity="medium",
            owasp=OWASP_MISCONF,
            endpoint=endpoint,
            detail="The server echoes any Origin. Impact is limited without credentials, "
                   "but the policy is too permissive.",
            evidence={"access-control-allow-origin": acao},
        ))
    elif acao == "*" and creds:
        findings.append(Finding(
            check="cors",
            title="Wildcard CORS origin combined with credentials",
            severity="medium",
            owasp=OWASP_MISCONF,
            endpoint=endpoint,
            detail="Wildcard origin with credentials is invalid per spec and signals a misconfigured policy.",
            evidence={"access-control-allow-origin": acao, "access-control-allow-credentials": "true"},
        ))
    return findings


def check_exposed_endpoints(ctx):
    """Documentation, actuator, debug, and secret files should not be public."""
    findings = []

    # Baseline: some servers (SPAs, gateways) answer 200 for every path. If a
    # random path returns 200, only report a probe whose body differs from it.
    baseline_path = f"/apisec-baseline-{uuid.uuid4().hex[:12]}"
    baseline = ctx.request("GET", ctx.origin + baseline_path)
    catch_all = baseline is not None and baseline.status_code == 200
    baseline_body = (baseline.text or "").replace(baseline_path, "") if catch_all else ""

    for path, severity, title in EXPOSED_PATHS:
        url = ctx.origin + path
        resp = ctx.request("GET", url)
        if resp is None or resp.status_code != 200:
            continue
        if catch_all and same_content((resp.text or "").replace(path, ""), baseline_body):
            continue  # same page as a random nonexistent path: not a real exposure
        findings.append(Finding(
            check="exposed_endpoints",
            title=title,
            severity=severity,
            owasp=OWASP_INVENTORY,
            endpoint=f"GET {path}",
            detail="A sensitive path responded with HTTP 200 to an unauthenticated request.",
            evidence={"url": url, "status": resp.status_code},
        ))
    return findings


def check_verbose_errors(ctx):
    """Error pages that leak stack traces or database errors aid attackers."""
    findings = []
    url = ctx.base_url + "/apisec-probe'\"<"
    resp = ctx.request("GET", url)
    if resp is None:
        return findings
    body = resp.text or ""
    hits = [m for m in ERROR_MARKERS if m in body]
    if hits:
        findings.append(Finding(
            check="verbose_errors",
            title="Verbose error output leaks internal details",
            severity="medium",
            owasp=OWASP_MISCONF,
            endpoint="GET (malformed path)",
            detail="An error response contains stack trace or backend error markers.",
            evidence={"url": url, "status": resp.status_code, "markers": hits},
        ))
    return findings


CHECKS = [
    check_unauthenticated_access,
    check_security_headers,
    check_cors,
    check_exposed_endpoints,
    check_verbose_errors,
]


def run_checks(ctx):
    findings = []
    for check in CHECKS:
        findings.extend(check(ctx))
    return findings
