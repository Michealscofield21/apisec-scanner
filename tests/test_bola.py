from apisec.bola import check_bola
from apisec.context import ScanContext


class FakeResponse:
    def __init__(self, status=200, text=""):
        self.status_code = status
        self.headers = {}
        self.text = text


class FakeSession:
    def __init__(self, handler):
        self.handler = handler
        self.calls = []

    def request(self, method, url, headers=None, **kwargs):
        self.calls.append((method, url, headers or {}))
        return self.handler(method, url, headers or {})


def make_ctx(handler):
    return ScanContext(session=FakeSession(handler), base_url="https://api.test", operations=[])


OPS = [{"method": "GET", "path": "/orders/{id}", "security": [{"bearer": []}], "operation": {}}]


def vulnerable(m, u, h):
    """Returns each object's own content to ANY valid token (classic BOLA)."""
    if h.get("Authorization", "").startswith("Bearer tok"):
        return FakeResponse(200, f'{{"order": "{u.rsplit("/", 1)[1]}"}}')
    return FakeResponse(401)


def secure(m, u, h):
    """Owner-only: user A (tokA) owns 100, user B (tokB) owns 200."""
    owner = {"tokA": "100", "tokB": "200"}.get(h.get("Authorization", "")[7:])
    oid = u.rsplit("/", 1)[1]
    if owner == oid:
        return FakeResponse(200, f'{{"order": "{oid}"}}')
    return FakeResponse(403)


def run(handler, ops=OPS, id_a="100", id_b="200"):
    ctx = make_ctx(handler)
    return ctx, check_bola(ctx, ops, token_a="tokA", token_b="tokB", id_a=id_a, id_b=id_b)


def test_bola_flagged_when_user_a_can_read_user_b_object():
    ctx, findings = run(vulnerable)
    assert len(findings) == 1
    assert findings[0].severity == "high"
    assert findings[0].evidence["url"].endswith("/orders/200")


def test_bola_not_flagged_on_properly_secured_endpoint():
    ctx, findings = run(secure)
    assert findings == []


def test_bola_uses_user_a_token_for_the_cross_user_request():
    ctx, _ = run(vulnerable)
    # control A->A, control B->B, then the real test A->B
    assert [c[2]["Authorization"] for c in ctx.session.calls] == ["Bearer tokA", "Bearer tokB", "Bearer tokA"]
    assert ctx.session.calls[2][1].endswith("/orders/200")


def test_bola_uses_object_id_a_for_the_control_request():
    ctx, _ = run(vulnerable)
    assert ctx.session.calls[0][1].endswith("/orders/100")


def test_bola_not_flagged_on_public_endpoint_ignoring_ids():
    # Same body for every id/token: can't tell a leak from an endpoint that ignores the id.
    ctx, findings = run(lambda m, u, h: FakeResponse(200, "same page"))
    assert findings == []
    assert any("inconclusive" in n for n in ctx.notes)


def test_bola_not_flagged_when_cross_user_body_is_just_an_error_message():
    def handler(m, u, h):
        if u.endswith("/orders/200") and h["Authorization"] == "Bearer tokA":
            return FakeResponse(200, '{"error": "forbidden"}')
        return secure(m, u, h)
    ctx, findings = run(handler)
    assert findings == []
    assert any("Review manually" in n for n in ctx.notes)


def test_bola_skipped_with_note_when_user_a_cannot_read_own_object():
    ctx, findings = run(lambda m, u, h: FakeResponse(404))
    assert findings == []
    assert len(ctx.session.calls) == 1  # stopped after the failed control
    assert any("--object-id-a" in n for n in ctx.notes)


def test_bola_skipped_with_note_when_user_b_cannot_read_own_object():
    def handler(m, u, h):
        return FakeResponse(200, "a") if h["Authorization"] == "Bearer tokA" else FakeResponse(401)
    ctx, findings = run(handler)
    assert findings == []
    assert any("--object-id-b" in n for n in ctx.notes)


def test_bola_object_id_with_backslash_sequences_is_inserted_literally():
    ctx, _ = run(vulnerable, id_b=r"a\1b")
    urls = [c[1] for c in ctx.session.calls]
    assert any(u.endswith("/orders/a%5C1b") for u in urls)
    assert not any("aidb" in u for u in urls)


def test_bola_object_id_cannot_change_path_structure():
    ctx, _ = run(vulnerable, id_b="7/../admin")
    urls = [c[1] for c in ctx.session.calls]
    assert any(u.endswith("/orders/7%2F..%2Fadmin") for u in urls)
    assert not any("/admin" in u and "%2F" not in u for u in urls)


def test_bola_skips_multi_parameter_paths():
    ops = [{"method": "GET", "path": "/orgs/{org_id}/orders/{id}",
            "security": [{"bearer": []}], "operation": {}}]
    ctx, findings = run(vulnerable, ops)
    assert findings == []
    assert ctx.session.calls == []


def test_bola_skips_operations_without_security():
    ops = [{"method": "GET", "path": "/public/{id}", "security": None, "operation": {}}]
    ctx, findings = run(vulnerable, ops)
    assert findings == [] and ctx.session.calls == []


def test_bola_skips_non_get_methods():
    ops = [{"method": "POST", "path": "/orders/{id}", "security": [{"bearer": []}], "operation": {}}]
    ctx, findings = run(vulnerable, ops)
    assert findings == [] and ctx.session.calls == []
