from apisec.bola import check_bola
from apisec.context import ScanContext


class FakeResponse:
    def __init__(self, status=200):
        self.status_code = status
        self.headers = {}
        self.text = ""


class FakeSession:
    def __init__(self, handler):
        self.handler = handler
        self.calls = []

    def request(self, method, url, headers=None, **kwargs):
        self.calls.append((method, url, headers or {}))
        return self.handler(method, url, headers or {})


def make_ctx(handler):
    return ScanContext(session=FakeSession(handler), base_url="https://api.test", operations=[])


def test_bola_flagged_when_user_a_can_read_user_b_object():
    ops = [{"method": "GET", "path": "/orders/{id}", "security": [{"bearer": []}], "operation": {}}]
    ctx = make_ctx(lambda m, u, h: FakeResponse(200))
    findings = check_bola(ctx, ops, token_a="tokA", token_b="tokB", id_a="100", id_b="200")
    assert len(findings) == 1
    assert findings[0].severity == "high"
    assert findings[0].evidence["url"].endswith("/orders/200")


def test_bola_uses_user_a_token_in_authorization_header():
    ops = [{"method": "GET", "path": "/orders/{id}", "security": [{"bearer": []}], "operation": {}}]
    ctx = make_ctx(lambda m, u, h: FakeResponse(200))
    check_bola(ctx, ops, token_a="tokA", token_b="tokB", id_a="100", id_b="200")
    sent_headers = ctx.session.calls[0][2]
    assert sent_headers["Authorization"] == "Bearer tokA"


def test_bola_not_flagged_when_access_denied():
    ops = [{"method": "GET", "path": "/orders/{id}", "security": [{"bearer": []}], "operation": {}}]
    ctx = make_ctx(lambda m, u, h: FakeResponse(403))
    findings = check_bola(ctx, ops, token_a="tokA", token_b="tokB", id_a="100", id_b="200")
    assert findings == []


def test_bola_skips_multi_parameter_paths():
    ops = [{"method": "GET", "path": "/orgs/{org_id}/orders/{id}",
            "security": [{"bearer": []}], "operation": {}}]
    ctx = make_ctx(lambda m, u, h: FakeResponse(200))
    findings = check_bola(ctx, ops, token_a="tokA", token_b="tokB", id_a="100", id_b="200")
    assert findings == []


def test_bola_skips_operations_without_security():
    ops = [{"method": "GET", "path": "/public/{id}", "security": None, "operation": {}}]
    ctx = make_ctx(lambda m, u, h: FakeResponse(200))
    assert check_bola(ctx, ops, "a", "b", "1", "2") == []


def test_bola_skips_non_get_methods():
    ops = [{"method": "POST", "path": "/orders/{id}", "security": [{"bearer": []}], "operation": {}}]
    ctx = make_ctx(lambda m, u, h: FakeResponse(200))
    assert check_bola(ctx, ops, "a", "b", "1", "2") == []
