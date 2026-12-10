"""Secrets in files that git ignores and has never committed: reported, but not failing."""
import json
import shutil
import subprocess

import pytest

from agentes.common import audits
from agentes.common.git_status import local_only
from agentes.common.orchestrator import run_pipeline

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")

# Split in two so this file does not hold a token-shaped literal itself.
TOKEN_LINE = 'github_token: "ghp_' '16C7e42F292c6912E7710c838347Ae178B4a"\n'


def _git(repo, *args):
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", *args],
        cwd=repo, check=True, capture_output=True,
    )


def _repo(tmp_path):
    repo = tmp_path / "project"
    repo.mkdir()
    _git(repo, "init", "-q")
    (repo / ".gitignore").write_text("config.yaml\n", encoding="utf-8")
    (repo / "app.py").write_text('"""App."""\n', encoding="utf-8")
    _git(repo, "add", ".gitignore", "app.py")
    _git(repo, "commit", "-q", "-m", "init")
    return repo


def _secrets_stage(report):
    return next(s for s in report["stages"] if s["name"] == "defensive_secrets")


def test_ignored_never_committed_file_is_local(tmp_path):
    repo = _repo(tmp_path)
    (repo / "config.yaml").write_text(TOKEN_LINE, encoding="utf-8")
    (repo / "settings.yaml").write_text(TOKEN_LINE, encoding="utf-8")
    assert local_only([str(repo / "config.yaml"), str(repo / "settings.yaml"), str(repo / "app.py")]) == {
        str(repo / "config.yaml")}


def test_pipeline_reports_a_local_secret_without_failing(tmp_path):
    repo = _repo(tmp_path)
    (repo / "config.yaml").write_text(TOKEN_LINE, encoding="utf-8")
    report, code = run_pipeline(str(repo), output_dir=str(tmp_path / "out"), prefer_bandit=False,
                                check_vulnerabilities=False)
    stage = _secrets_stage(report)
    assert code == 0 and stage["status"] == "ok" and stage["local_secrets"] == 1
    assert "1 in local files ignored by git (not failing)" in stage["summary"]
    [secret] = [f for f in report["findings"] if f["rule_id"].startswith("SECRET")]
    assert (secret["rule_id"], secret["level"], secret["category"]) == ("SECRET-LOCAL", "LOW", "security")
    assert "has never been committed" in secret["message"]
    sarif = json.loads(open(report["artifacts"]["sarif"], encoding="utf-8").read())
    assert "SECRET-LOCAL" in {r["id"] for r in sarif["runs"][0]["tool"]["driver"]["rules"]}


def test_tracked_file_still_fails_even_if_listed_in_gitignore(tmp_path):
    repo = _repo(tmp_path)
    (repo / "config.yaml").write_text(TOKEN_LINE, encoding="utf-8")
    _git(repo, "add", "-f", "config.yaml")
    report, code = run_pipeline(str(repo), output_dir=str(tmp_path / "out"), prefer_bandit=False,
                                check_vulnerabilities=False)
    assert code == 1 and _secrets_stage(report)["status"] == "fail"
    assert any(f["rule_id"] == "SECRET" and f["level"] == "HIGH" for f in report["findings"])


def test_file_ignored_after_being_committed_still_fails(tmp_path):
    # The value is still in the history, so removing and ignoring the file does not make it local.
    repo = _repo(tmp_path)
    (repo / "config.yaml").write_text(TOKEN_LINE, encoding="utf-8")
    _git(repo, "add", "-f", "config.yaml")
    _git(repo, "commit", "-q", "-m", "oops")
    _git(repo, "rm", "-q", "--cached", "config.yaml")
    _git(repo, "commit", "-q", "-m", "untrack")
    assert local_only([str(repo / "config.yaml")]) == set()
    report, code = run_pipeline(str(repo), output_dir=str(tmp_path / "out"), prefer_bandit=False,
                                check_vulnerabilities=False)
    assert code == 1 and _secrets_stage(report)["status"] == "fail"


def test_outside_a_repository_nothing_is_local(tmp_path):
    (tmp_path / "config.yaml").write_text(TOKEN_LINE, encoding="utf-8")
    assert local_only([str(tmp_path / "config.yaml")]) == set()
    findings = audits.mark_local_secrets(audits.scan_secrets(str(tmp_path / "config.yaml")))
    assert [(f.rule_id, f.level) for f in findings] == [("SECRET", "HIGH")]


def test_repository_environment_variables_do_not_redirect_git(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    (repo / "config.yaml").write_text(TOKEN_LINE, encoding="utf-8")
    other = tmp_path / "other"
    other.mkdir()
    _git(other, "init", "-q")
    monkeypatch.setenv("GIT_DIR", str(other / ".git"))
    monkeypatch.setenv("GIT_WORK_TREE", str(other))
    assert local_only([str(repo / "config.yaml")]) == {str(repo / "config.yaml")}


def test_secrets_command_exits_zero_for_local_secrets_only(tmp_path, capsys):
    from agentes.cli import main

    repo = _repo(tmp_path)
    (repo / "config.yaml").write_text(TOKEN_LINE, encoding="utf-8")
    assert main(["secrets", str(repo), "--no-color"]) == 0
    out = capsys.readouterr().out
    assert "[LOW]" in out and "local files that git ignores" in out

    (repo / "app.py").write_text('"""App."""\nTOKEN = "ghp_' '16C7e42F292c6912E7710c838347Ae178B4a"\n',
                                 encoding="utf-8")
    assert main(["secrets", str(repo), "--no-color"]) == 1


def test_baseline_does_not_store_local_secrets(tmp_path):
    from agentes.common.baseline import write_baseline

    repo = _repo(tmp_path)
    (repo / "config.yaml").write_text(TOKEN_LINE, encoding="utf-8")
    report, _ = run_pipeline(str(repo), output_dir=str(tmp_path / "out"), prefer_bandit=False,
                             check_vulnerabilities=False)
    saved, _ = write_baseline(str(tmp_path / "baseline.json"), report["findings"], str(repo))
    assert saved == 0


def test_without_git_nothing_is_local(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    (repo / "config.yaml").write_text(TOKEN_LINE, encoding="utf-8")
    monkeypatch.setattr(shutil, "which", lambda name: None)
    assert local_only([str(repo / "config.yaml")]) == set()


def test_git_that_cannot_start_counts_as_not_local(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    (repo / "config.yaml").write_text(TOKEN_LINE, encoding="utf-8")

    def broken(*args, **kwargs):
        raise OSError("cannot run git")

    monkeypatch.setattr(subprocess, "run", broken)
    assert local_only([str(repo / "config.yaml")]) == set()
