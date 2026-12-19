import pytest

from apisec.cli import main


def test_main_exits_when_neither_spec_nor_base_url_given():
    with pytest.raises(SystemExit) as exc_info:
        main([])
    assert exc_info.value.code != 0


def test_partial_bola_flags_are_skipped_not_crashed(tmp_path, capsys, live_url):
    spec_path = tmp_path / "spec.yaml"
    spec_path.write_text(f"servers:\n  - url: {live_url}\npaths: {{}}\n")
    # Only two of the four required BOLA flags are given.
    exit_code = main([
        "--spec", str(spec_path),
        "--out", str(tmp_path / "report.md"),
        "--token-a", "sometoken",
        "--object-id-a", "1",
    ])
    out = capsys.readouterr().out
    assert "BOLA check skipped" in out
    assert exit_code == 0


# --- regression: a scan that couldn't run must never look like a clean scan ---

def test_unreachable_target_exits_2_and_writes_no_report(tmp_path, capsys):
    out = tmp_path / "report.md"
    code = main(["--base-url", "http://127.0.0.1:9", "--out", str(out), "--fail-on", "high"])
    assert code == 2
    assert not out.exists()
    assert "Could not reach" in capsys.readouterr().err


def test_missing_spec_file_is_a_clean_error_not_a_traceback(tmp_path, capsys):
    code = main(["--spec", str(tmp_path / "nope.yaml"), "--out", str(tmp_path / "r.md")])
    assert code == 2
    assert "not found" in capsys.readouterr().err


def test_non_object_spec_is_a_clean_error(tmp_path, capsys):
    spec = tmp_path / "spec.json"
    spec.write_text("[]")
    assert main(["--spec", str(spec), "--base-url", "http://127.0.0.1:9"]) == 2
    assert "object" in capsys.readouterr().err


def test_relative_server_url_is_a_clean_error(tmp_path, capsys):
    spec = tmp_path / "spec.yaml"
    spec.write_text("servers:\n  - url: /v1\npaths: {}\n")
    assert main(["--spec", str(spec)]) == 2
    assert "--base-url" in capsys.readouterr().err


def test_base_url_without_scheme_is_a_clean_error(capsys):
    assert main(["--base-url", "localhost:8000"]) == 2
    assert "Invalid base URL" in capsys.readouterr().err


def test_non_jwt_token_gets_a_warning(tmp_path, capsys, live_url):
    code = main(["--base-url", live_url, "--out", str(tmp_path / "r.md"), "--token", "opaque-token"])
    assert code == 0
    assert "does not look like a JWT" in capsys.readouterr().out


def test_reachable_clean_target_exits_0(tmp_path, live_url):
    assert main(["--base-url", live_url, "--out", str(tmp_path / "r.md")]) == 0


def test_requests_failing_mid_scan_mark_scan_incomplete(tmp_path, live_url, monkeypatch, capsys):
    import requests

    from apisec import cli
    real = requests.Session.request
    calls = {"n": 0}

    def flaky(self, method, url, **kw):
        calls["n"] += 1
        if calls["n"] > 1:  # preflight succeeds, everything after fails
            raise requests.ConnectionError("boom")
        return real(self, method, url, **kw)

    monkeypatch.setattr(requests.Session, "request", flaky)
    out = tmp_path / "r.md"
    assert cli.main(["--base-url", live_url, "--out", str(out)]) == 2
    assert "incomplete" in out.read_text().lower()


def test_unwritable_report_path_is_a_clean_error(tmp_path, live_url, capsys):
    code = main(["--base-url", live_url, "--out", str(tmp_path / "no_such_dir" / "r.md")])
    assert code == 2
    assert "Could not write report" in capsys.readouterr().err


def test_bola_notes_reach_the_report(tmp_path, live_url):
    spec = tmp_path / "spec.yaml"
    spec.write_text(
        f"servers:\n  - url: {live_url}\nsecurity:\n  - b: []\n"
        "paths:\n  /orders/{id}:\n    get: {}\n"
    )
    out = tmp_path / "r.md"
    main(["--spec", str(spec), "--out", str(out), "--token-a", "a", "--token-b", "b",
          "--object-id-a", "1", "--object-id-b", "2"])
    assert "BOLA skipped" in out.read_text()  # live_url 404s everything -> control request fails


def test_ssl_failure_suggests_insecure_flag(tmp_path, monkeypatch, capsys):
    import requests

    def boom(self, method, url, **kw):
        raise requests.exceptions.SSLError("certificate verify failed")

    monkeypatch.setattr(requests.Session, "request", boom)
    assert main(["--base-url", "https://self-signed.test", "--out", str(tmp_path / "r.md")]) == 2
    assert "--insecure" in capsys.readouterr().err


def test_insecure_flag_reaches_the_request(tmp_path, monkeypatch):
    import requests
    seen = []

    class Resp:
        status_code = 404
        headers = {}
        text = ""

    def spy(self, method, url, **kw):
        seen.append(kw.get("verify"))
        return Resp()

    monkeypatch.setattr(requests.Session, "request", spy)
    main(["--base-url", "https://t.test", "--insecure", "--out", str(tmp_path / "r.md")])
    assert seen and all(v is False for v in seen)
    seen.clear()
    main(["--base-url", "https://t.test", "--out", str(tmp_path / "r.md")])
    assert seen and all(v is True for v in seen)
