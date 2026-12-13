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
