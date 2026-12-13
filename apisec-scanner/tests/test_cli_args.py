import pytest

from apisec.cli import main


def test_main_exits_when_neither_spec_nor_base_url_given():
    with pytest.raises(SystemExit) as exc_info:
        main([])
    assert exc_info.value.code != 0


def test_partial_bola_flags_are_skipped_not_crashed(tmp_path, capsys):
    spec_path = tmp_path / "spec.yaml"
    spec_path.write_text("servers:\n  - url: http://127.0.0.1:1\npaths: {}\n")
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
