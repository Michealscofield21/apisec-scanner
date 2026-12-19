import pytest
import requests

from apisec.context import ScanContext


class RaisingSession:
    """Simulates a real network failure (DNS error, timeout, connection refused)."""

    def request(self, method, url, headers=None, **kwargs):
        raise requests.ConnectionError("simulated connection failure")


class RecordingSession:
    def __init__(self):
        self.last_call = None

    def request(self, method, url, headers=None, **kwargs):
        self.last_call = {"method": method, "url": url, "headers": headers, "kwargs": kwargs}
        return "ok"


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE", "TRACE", "CONNECT"])
def test_request_refuses_unsafe_methods(method):
    ctx = ScanContext(session=RecordingSession(), base_url="https://api.test")
    with pytest.raises(ValueError):
        ctx.request(method, "https://api.test/x")


@pytest.mark.parametrize("method", ["GET", "HEAD", "OPTIONS", "get", "head", "options"])
def test_request_allows_safe_methods_case_insensitively(method):
    session = RecordingSession()
    ctx = ScanContext(session=session, base_url="https://api.test")
    result = ctx.request(method, "https://api.test/x")
    assert result == "ok"
    assert session.last_call["method"] == method.upper()


def test_request_returns_none_on_connection_error_instead_of_raising():
    ctx = ScanContext(session=RaisingSession(), base_url="https://api.test")
    assert ctx.request("GET", "https://api.test/x") is None


def test_request_does_not_follow_redirects():
    session = RecordingSession()
    ctx = ScanContext(session=session, base_url="https://api.test")
    ctx.request("GET", "https://api.test/x")
    assert session.last_call["kwargs"]["allow_redirects"] is False


def test_request_sets_identifying_user_agent():
    session = RecordingSession()
    ctx = ScanContext(session=session, base_url="https://api.test")
    ctx.request("GET", "https://api.test/x")
    assert "apisec-scanner" in session.last_call["headers"]["User-Agent"]


def test_request_merges_custom_headers_without_dropping_user_agent():
    session = RecordingSession()
    ctx = ScanContext(session=session, base_url="https://api.test")
    ctx.request("GET", "https://api.test/x", headers={"Authorization": "Bearer t"})
    assert session.last_call["headers"]["Authorization"] == "Bearer t"
    assert "User-Agent" in session.last_call["headers"]


def test_origin_strips_path_query_and_fragment():
    ctx = ScanContext(session=RecordingSession(), base_url="https://api.test:8443/v1/service?x=1")
    assert ctx.origin == "https://api.test:8443"


def test_failed_requests_are_counted_and_last_error_recorded():
    ctx = ScanContext(session=RaisingSession(), base_url="https://api.test")
    ctx.request("GET", "https://api.test/a")
    ctx.request("GET", "https://api.test/b")
    assert ctx.requests_sent == 2
    assert ctx.failures == 2
    assert "ConnectionError" in ctx.last_error


def test_successful_requests_do_not_count_as_failures():
    ctx = ScanContext(session=RecordingSession(), base_url="https://api.test")
    ctx.request("GET", "https://api.test/a")
    assert ctx.requests_sent == 1 and ctx.failures == 0 and ctx.last_error is None


def test_notes_lists_are_not_shared_between_contexts():
    a = ScanContext(session=RecordingSession(), base_url="https://a.test")
    b = ScanContext(session=RecordingSession(), base_url="https://b.test")
    a.notes.append("x")
    assert b.notes == []


def test_user_agent_uses_package_version():
    from apisec import __version__
    from apisec.context import USER_AGENT
    assert __version__ in USER_AGENT


def test_verify_is_passed_explicitly_to_every_request():
    class Capture:
        def request(self, method, url, **kw):
            self.kw = kw
            return None
    session = Capture()
    ScanContext(session=session, base_url="https://a.test", verify=False).request("GET", "https://a.test/")
    assert session.kw["verify"] is False
    ScanContext(session=session, base_url="https://a.test").request("GET", "https://a.test/")
    assert session.kw["verify"] is True


def test_insecure_is_not_overridden_by_ca_bundle_env_vars(monkeypatch):
    """Regression: REQUESTS_CA_BUNDLE used to silently re-enable verification."""
    import requests
    from requests.adapters import HTTPAdapter

    seen = {}

    def fake_send(self, request, **kwargs):
        seen["verify"] = kwargs["verify"]
        raise requests.ConnectionError("stop here")

    monkeypatch.setattr(HTTPAdapter, "send", fake_send)
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", __file__)
    monkeypatch.setenv("CURL_CA_BUNDLE", __file__)
    ctx = ScanContext(session=requests.Session(), base_url="https://a.test", verify=False)
    ctx.request("GET", "https://a.test/")
    assert seen["verify"] is False
