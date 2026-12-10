"""Customer journey: a first run without an inventory or scope said "QVerify could not read its files or open the requested
interface." and "The Challenge scope must be a regular file." Errors now name the file and how to create it."""
from acxelin_verify import cli


def test_cli_names_missing_files_and_creates_home(tmp_path, capsys):
    home = tmp_path / "new"
    args = ["--home", str(home)]
    assert cli.main(args + ["endpoint", "lab"]) == 1
    error = capsys.readouterr().err
    assert str(home / "verify.toml") in error and "Inventory section" in error and home.is_dir()
    assert cli.main(args + ["challenge-cases", "lab"]) == 1
    error = capsys.readouterr().err
    assert str(home / "challenge-scope.toml") in error and "Challenge section" in error
    cli.main(args + ["doctor"])
    output = capsys.readouterr().out
    assert f"Missing: {home / 'verify.toml'}" in output
    assert f"Missing: {home / 'challenge-scope.toml'}" in output
    (home / "verify.toml").write_text("", encoding="utf-8")
    cli.main(args + ["doctor"])
    assert f"Found: {home / 'verify.toml'}" in capsys.readouterr().out


def test_qverify_has_no_console():
    """QVerify is used through MCP and the command line only."""
    import importlib.util

    import pytest
    assert importlib.util.find_spec("acxelin_verify.console") is None
    with pytest.raises(SystemExit):
        cli.main(["console"])
    assert "console" not in cli.START


def test_doctor_says_its_version_and_how_to_create_each_missing_file(tmp_path, capsys):
    from importlib.metadata import version
    cli.main(["--home", str(tmp_path), "doctor"])
    out = capsys.readouterr().out
    assert f"acxelin-qverify {version('acxelin-qverify')}" in out
    assert "config/verify.example.toml" in out and "config/challenge-scope.example.toml" in out
