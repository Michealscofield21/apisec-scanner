"""Broken Object Level Authorization (BOLA/IDOR) check.

Requires two authenticated identities (tokens) and one object ID known to
belong to each. For every GET operation in the spec that takes a single path
parameter and declares a security requirement, this requests User B's object
using User A's token. A successful response means the endpoint is not
checking object ownership.

Only GET requests are sent, via ScanContext.request, which refuses
state-changing methods.
"""
import re

from .models import Finding

OWASP_BOLA = "API1:2023 Broken Object Level Authorization"

PARAM_RE = re.compile(r"\{([^}]+)\}")


def check_bola(ctx, operations, token_a: str, token_b: str, id_a: str, id_b: str):
    findings = []
    for op in operations:
        if op["method"] != "GET" or not op.get("security"):
            continue
        params = PARAM_RE.findall(op["path"])
        if len(params) != 1:
            continue  # multi-parameter paths need manual review, skip for v0.2

        path_with_b_id = PARAM_RE.sub(str(id_b), op["path"])
        url = ctx.base_url + path_with_b_id
        resp = ctx.request("GET", url, headers={"Authorization": f"Bearer {token_a}"})
        if resp is not None and 200 <= resp.status_code < 300:
            findings.append(Finding(
                check="bola",
                title="User A's token can read User B's object",
                severity="high",
                owasp=OWASP_BOLA,
                endpoint=f"GET {op['path']}",
                detail="Requesting another user's object ID while authenticated as a different "
                       "user returned a successful response. The endpoint does not appear to "
                       "verify that the caller owns the requested object.",
                evidence={"url": url, "status": resp.status_code, "requested_object_id": str(id_b)},
            ))
    return findings
