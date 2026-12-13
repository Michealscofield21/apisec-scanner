import json

from apisec.models import Finding
from apisec.report import to_json, to_markdown

FINDINGS = [
    Finding(check="unauthenticated_access", title="Open endpoint", severity="high",
            owasp="API2:2023 Broken Authentication", endpoint="GET /users/1",
            detail="No auth required.", evidence={"status": 200}),
    Finding(check="security_headers", title="Missing nosniff", severity="low",
            owasp="API8:2023 Security Misconfiguration", endpoint="GET /",
            detail="Header missing.", evidence={}),
]


def test_to_json_is_valid_and_contains_findings():
    payload = json.loads(to_json("https://api.test", FINDINGS))
    assert payload["target"] == "https://api.test"
    assert len(payload["findings"]) == 2
    assert payload["findings"][0]["check"] == "unauthenticated_access"


def test_to_json_summary_counts_by_severity():
    payload = json.loads(to_json("https://api.test", FINDINGS))
    assert payload["summary"]["high"] == 1
    assert payload["summary"]["low"] == 1
    assert payload["summary"]["medium"] == 0


def test_to_markdown_contains_target_and_counts():
    md = to_markdown("https://api.test", FINDINGS)
    assert "https://api.test" in md
    assert "**Total findings:** 2" in md


def test_to_markdown_orders_high_severity_first():
    md = to_markdown("https://api.test", FINDINGS)
    assert md.index("[HIGH]") < md.index("[LOW]")


def test_to_markdown_handles_no_findings():
    md = to_markdown("https://api.test", [])
    assert "No misconfigurations detected" in md
    assert "**Total findings:** 0" in md


def test_to_markdown_includes_evidence_block():
    md = to_markdown("https://api.test", FINDINGS)
    assert '"status": 200' in md
