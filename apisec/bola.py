"""Broken Object Level Authorization (BOLA/IDOR) check.

Requires two authenticated identities (tokens) and one object ID known to
belong to each. For every GET operation in the spec that takes a single path
parameter and declares a security requirement, the check runs three requests:

  1. User A's token on A's own object  (control: the endpoint works for A)
  2. User B's token on B's own object  (control: B's object exists, and its
                                        content differs from A's)
  3. User A's token on B's object      (the actual test)

It only reports a finding when request 3 succeeds AND returns B's object
(matching request 2) rather than A's own object or a generic page. That keeps
public endpoints, catch-all servers and APIs that ignore the ID from being
reported as BOLA.

Only GET requests are sent, via ScanContext.request, which refuses
state-changing methods.
"""
import re
from urllib.parse import quote

from .models import Finding
from .util import same_content as _fuzzy_same

OWASP_BOLA = "API1:2023 Broken Object Level Authorization"


def same_content(a: str, b: str) -> bool:
    # Strict: two objects that differ only by an ID or name must not match.
    return _fuzzy_same(a, b, fuzzy=False)


PARAM_RE = re.compile(r"\{([^}]+)\}")


def _fetch(ctx, path: str, object_id, token: str):
    # Substitute via a function so IDs containing backslashes or group
    # references (e.g. "a\1b") are inserted literally, and percent-encode the
    # ID so it can't change the path structure ("7/../admin").
    encoded = quote(str(object_id), safe="")
    url = ctx.base_url + PARAM_RE.sub(lambda _m: encoded, path)
    resp = ctx.request("GET", url, headers={"Authorization": f"Bearer {token}"})
    return url, resp


def _ok(resp) -> bool:
    return resp is not None and 200 <= resp.status_code < 300


def _text(resp) -> str:
    return (getattr(resp, "text", "") or "") if resp is not None else ""


def check_bola(ctx, operations, token_a: str, token_b: str, id_a: str, id_b: str):
    findings = []
    for op in operations:
        if op["method"] != "GET" or not op.get("security"):
            continue
        if len(PARAM_RE.findall(op["path"])) != 1:
            continue  # multi-parameter paths need manual review, skip for v0.2

        label = f"GET {op['path']}"

        url_aa, r_aa = _fetch(ctx, op["path"], id_a, token_a)
        if not _ok(r_aa):
            ctx.notes.append(f"BOLA skipped for {label}: user A could not read their own object "
                             f"({url_aa}); check --token-a / --object-id-a.")
            continue

        url_bb, r_bb = _fetch(ctx, op["path"], id_b, token_b)
        if not _ok(r_bb):
            ctx.notes.append(f"BOLA skipped for {label}: user B could not read their own object "
                             f"({url_bb}); check --token-b / --object-id-b.")
            continue

        if same_content(_text(r_aa), _text(r_bb)):
            ctx.notes.append(f"BOLA inconclusive for {label}: the two users' objects returned "
                             "identical responses, so a leak cannot be told apart from an "
                             "endpoint that ignores the ID. Use objects with different content.")
            continue

        url, r_ab = _fetch(ctx, op["path"], id_b, token_a)
        if not _ok(r_ab):
            continue  # access denied: the expected, secure behaviour

        if same_content(_text(r_ab), _text(r_bb)) and not same_content(_text(r_ab), _text(r_aa)):
            findings.append(Finding(
                check="bola",
                title="User A's token can read User B's object",
                severity="high",
                owasp=OWASP_BOLA,
                endpoint=label,
                detail="Requesting another user's object ID while authenticated as a different "
                       "user returned that user's object. The endpoint does not appear to "
                       "verify that the caller owns the requested object.",
                evidence={"url": url, "status": r_ab.status_code,
                          "requested_object_id": str(id_b),
                          "matches_user_b_own_response": True},
            ))
        else:
            ctx.notes.append(f"BOLA not flagged for {label}: user A got a 2xx for user B's object "
                             "but the body does not match user B's own view. Review manually.")
    return findings
