"""Run the full demo pipeline and pin the published headline numbers.

If a code change moves these numbers, the README results must be re-run and
updated; this test makes sure that cannot happen silently.
"""

from authlog_sentinel import cli


def test_demo_seed_42(tmp_path, capsys):
    assert cli.main(["demo", "--out", str(tmp_path), "--seed", "42"]) == 0
    out = capsys.readouterr().out
    results = (tmp_path / "results.md").read_text()
    assert results in out or results.splitlines()[0] in out
    assert "Alerts raised: **38** (28 true positive, 10 false positive" in results
    assert "**18 / 19**" in results
    assert "escalated by triage: **6 / 6**" in results
    assert "belonged to a successful attack: **0**" in results
    reports = list((tmp_path / "reports").glob("ALERT-*.md"))
    assert len(reports) == 38
    assert (tmp_path / "reports" / "alerts.csv").exists()


def test_detect_command_on_generated_log(tmp_path, capsys):
    cli.main(["generate", "--out", str(tmp_path / "d"), "--seed", "3", "--days", "10"])
    cli.main(["detect", str(tmp_path / "d" / "auth.log"), "--reports", str(tmp_path / "r")])
    out = capsys.readouterr().out
    assert "sshd events" in out and (tmp_path / "r" / "README.md").exists()


def test_set_override_parsing():
    assert cli._overrides(["R001.threshold=5", "R005.max_night_ratio=0.1"]) == {
        "R001": {"threshold": 5}, "R005": {"max_night_ratio": 0.1}}
