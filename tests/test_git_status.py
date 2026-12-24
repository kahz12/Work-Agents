"""Secrets in files that git ignores and has never committed: reported, but not failing."""
import json
import shutil
import subprocess
from types import SimpleNamespace

import pytest

from agentes.common import audits, git_status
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


# --- The audited repository is untrusted -----------------------------------------------------

def _script(path, marker):
    """A program the audited repository would like to see run: it leaves a file behind."""
    path.write_text(f"#!/bin/sh\ntouch '{marker}'\nexit 1\n", encoding="utf-8")
    path.chmod(0o755)
    return str(path)


def _signed_commit(repo, path):
    """Rewrite HEAD so that it adds path and carries a (bogus) gpg signature."""
    _git(repo, "add", "-f", path)
    _git(repo, "commit", "-q", "-m", "signed")
    raw = subprocess.run(["git", "cat-file", "commit", "HEAD"], cwd=repo, check=True, capture_output=True).stdout
    headers, message = raw.split(b"\n\n", 1)
    signature = b"gpgsig -----BEGIN PGP SIGNATURE-----\n \n AAAA\n -----END PGP SIGNATURE-----"
    made = subprocess.run(["git", "hash-object", "-t", "commit", "-w", "--stdin"], cwd=repo, check=True,
                          input=headers + b"\n" + signature + b"\n\n" + message, capture_output=True)
    _git(repo, "reset", "-q", "--soft", made.stdout.decode().strip())


def test_signature_program_of_the_repository_is_not_run(tmp_path):
    repo = _repo(tmp_path)
    marker = tmp_path / "ran"
    (repo / "config.yaml").write_text(TOKEN_LINE, encoding="utf-8")
    _signed_commit(repo, "config.yaml")
    _git(repo, "rm", "-q", "--cached", "config.yaml")
    _git(repo, "commit", "-q", "-m", "untrack")
    _git(repo, "config", "log.showSignature", "true")
    _git(repo, "config", "gpg.program", _script(tmp_path / "gpg.sh", marker))
    # The signature text must not get mixed with the file names either: the file was committed.
    assert local_only([str(repo / "config.yaml")]) == set()
    assert not marker.exists()


def test_missing_objects_are_not_fetched_from_the_remotes_of_the_repository(tmp_path):
    repo = _repo(tmp_path)
    marker = tmp_path / "ran"
    (repo / "config.yaml").write_text(TOKEN_LINE, encoding="utf-8")
    # A partial clone with a missing tree: git would fetch it, running the remote's uploadpack.
    tree = subprocess.run(["git", "rev-parse", "HEAD^{tree}"], cwd=repo, check=True, capture_output=True)
    name = tree.stdout.decode().strip()
    (repo / ".git" / "objects" / name[:2] / name[2:]).unlink()
    for key, value in (("core.repositoryFormatVersion", "1"), ("extensions.partialClone", "origin"),
                       ("remote.origin.url", str(tmp_path)), ("remote.origin.promisor", "true"),
                       ("protocol.allow", "always"), ("protocol.file.allow", "always"),
                       ("remote.origin.uploadpack", _script(tmp_path / "upload.sh", marker))):
        _git(repo, "config", key, value)
    assert local_only([str(repo / "config.yaml")]) == set()
    assert not marker.exists()


# --- Everything the history can hold ---------------------------------------------------------

def test_file_added_and_removed_in_a_merged_branch_is_not_local(tmp_path):
    # Default history simplification skips the branch, because the merge did not change the file.
    repo = _repo(tmp_path)
    _git(repo, "branch", "-M", "main")
    _git(repo, "checkout", "-q", "-b", "feat")
    (repo / "config.yaml").write_text(TOKEN_LINE, encoding="utf-8")
    _git(repo, "add", "-f", "config.yaml")
    _git(repo, "commit", "-q", "-m", "oops")
    _git(repo, "rm", "-q", "--cached", "config.yaml")
    _git(repo, "commit", "-q", "-m", "untrack")
    _git(repo, "checkout", "-q", "main")
    _git(repo, "merge", "-q", "--no-ff", "-m", "merge", "feat")
    _git(repo, "branch", "-q", "-D", "feat")
    assert local_only([str(repo / "config.yaml")]) == set()


def test_shallow_clone_cannot_prove_that_a_file_was_never_committed(tmp_path):
    repo = _repo(tmp_path)
    (repo / "config.yaml").write_text(TOKEN_LINE, encoding="utf-8")
    _git(repo, "add", "-f", "config.yaml")
    _git(repo, "commit", "-q", "-m", "oops")
    _git(repo, "rm", "-q", "--cached", "config.yaml")
    _git(repo, "commit", "-q", "-m", "untrack")
    _git(tmp_path, "clone", "-q", "--depth", "1", repo.as_uri(), "shallow")
    clone = tmp_path / "shallow"
    (clone / "config.yaml").write_text(TOKEN_LINE, encoding="utf-8")
    assert local_only([str(clone / "config.yaml")]) == set()


@pytest.mark.parametrize("diff_merges", [None, "off", "first-parent"])
def test_file_committed_only_in_a_merge_is_not_local(tmp_path, diff_merges):
    repo = _repo(tmp_path)
    _git(repo, "branch", "-M", "main")
    _git(repo, "checkout", "-q", "-b", "feat")
    _git(repo, "commit", "-q", "--allow-empty", "-m", "feat")
    _git(repo, "checkout", "-q", "main")
    _git(repo, "commit", "-q", "--allow-empty", "-m", "main")
    _git(repo, "merge", "-q", "--no-ff", "--no-commit", "feat")
    (repo / "config.yaml").write_text(TOKEN_LINE, encoding="utf-8")
    _git(repo, "add", "-f", "config.yaml")
    _git(repo, "commit", "-q", "-m", "merge")
    # Not committed: a commit that removes the file would give it away on its own.
    _git(repo, "rm", "-q", "--cached", "config.yaml")
    if diff_merges:
        _git(repo, "config", "log.diffMerges", diff_merges)
    assert local_only([str(repo / "config.yaml")]) == set()


def test_file_committed_in_the_first_commit_is_not_local(tmp_path):
    repo = tmp_path / "project"
    repo.mkdir()
    _git(repo, "init", "-q")
    (repo / "config.yaml").write_text(TOKEN_LINE, encoding="utf-8")
    _git(repo, "add", "config.yaml")
    _git(repo, "commit", "-q", "-m", "init")
    _git(repo, "rm", "-q", "--cached", "config.yaml")
    (repo / ".gitignore").write_text("config.yaml\n", encoding="utf-8")
    _git(repo, "config", "log.showRoot", "false")
    assert local_only([str(repo / "config.yaml")]) == set()


def test_replacement_refs_do_not_hide_a_commit(tmp_path):
    # 'git replace' changes what git shows on this machine, not what was pushed.
    repo = _repo(tmp_path)
    clean = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True)
    (repo / "config.yaml").write_text(TOKEN_LINE, encoding="utf-8")
    _git(repo, "add", "-f", "config.yaml")
    _git(repo, "commit", "-q", "-m", "oops")
    _git(repo, "replace", "HEAD", clean.stdout.decode().strip())
    _git(repo, "rm", "-q", "--cached", "config.yaml")
    assert local_only([str(repo / "config.yaml")]) == set()


# --- The value in the history, under any file name -------------------------------------------

def _marked(path):
    """(rule, line) of the secrets of one file, once the local ones are marked."""
    return [(f.rule_id, f.line) for f in audits.mark_local_secrets(audits.scan_secrets(str(path)))]


def _commit(repo, name, text, message="change"):
    (repo / name).write_text(text, encoding="utf-8")
    _git(repo, "add", "-f", name)
    _git(repo, "commit", "-q", "-m", message)


def test_secret_committed_under_another_file_name_still_fails(tmp_path):
    repo = _repo(tmp_path)
    _commit(repo, "settings.yaml", TOKEN_LINE)
    _git(repo, "rm", "-q", "--cached", "settings.yaml")
    (repo / "settings.yaml").rename(repo / "config.yaml")
    _git(repo, "commit", "-q", "-m", "make it local")
    assert local_only([str(repo / "config.yaml")]) == {str(repo / "config.yaml")}
    report, code = run_pipeline(str(repo), output_dir=str(tmp_path / "out"), prefer_bandit=False,
                                check_vulnerabilities=False)
    assert code == 1 and _secrets_stage(report)["local_secrets"] == 0


def test_only_the_value_that_was_committed_keeps_its_severity(tmp_path):
    # The token was moved from the code to a local file; the password beside it is new.
    repo = _repo(tmp_path)
    token = TOKEN_LINE.split('"')[1]
    _commit(repo, "app.py", f'connect("{token}")\n')
    _commit(repo, "app.py", '"""App."""\n')
    (repo / "config.yaml").write_text(TOKEN_LINE + 'db_password: "Zq8v-Lr2m-Xw4k"\n', encoding="utf-8")
    assert _marked(repo / "config.yaml") == [("SECRET", 1), ("SECRET-LOCAL", 2)]


def test_secret_in_a_commit_message_is_not_local(tmp_path):
    repo = _repo(tmp_path)
    _git(repo, "commit", "-q", "--allow-empty", "-m", "use " + TOKEN_LINE.split('"')[1])
    (repo / "config.yaml").write_text(TOKEN_LINE, encoding="utf-8")
    assert _marked(repo / "config.yaml") == [("SECRET", 1)]


def test_every_secret_of_a_line_must_be_local(tmp_path):
    repo = _repo(tmp_path)
    _commit(repo, "notes.txt", "Zq8v-Lr2m-Xw4k\n")
    line = "{" + TOKEN_LINE.strip().replace("github_token", '"github_token"') + ', "db_password": "Zq8v-Lr2m-Xw4k"}\n'
    (repo / "config.yaml").write_text(line, encoding="utf-8")
    assert _marked(repo / "config.yaml") == [("SECRET", 1)]


@pytest.mark.parametrize("committed, rule", [
    ("services:\n  db:\n    image: postgres:15\n    environment:\n      POSTGRES_USER: postgres\n", "SECRET-LOCAL"),
    ("PASSWORD_HINT: postgres-like\n", "SECRET-LOCAL"),
    ("    environment:\n      POSTGRES_PASSWORD: postgres\n", "SECRET"),
])
def test_a_password_that_is_an_everyday_word_counts_only_as_a_credential(tmp_path, committed, rule):
    repo = _repo(tmp_path)
    _commit(repo, "compose.yml", committed)
    (repo / "config.yaml").write_text('db_password: "postgres"\n', encoding="utf-8")
    assert _marked(repo / "config.yaml") == [(rule, 1)]


def _pem(*body):
    # Written in two parts, so this file holds no key header.
    return "\n".join(["-----BEGIN " "PRIVATE KEY-----", *body, "-----END " "PRIVATE KEY-----", ""])


@pytest.mark.parametrize("local, rule", [
    (_pem("MIIEvQIBADANBgkqhkiG9w0BAQEF", "Zq8vLr2mXw4kTp9sQ1xB"), "SECRET"),
    # Same first line, as every key of that type has: it is another key.
    (_pem("MIIEvQIBADANBgkqhkiG9w0BAQEF", "Hn5cRf7tYb3gUj6mKl8D"), "SECRET-LOCAL"),
    # On one line, as in the JSON file of a service account.
    ('key: "' + _pem("MIIEvQIBADANBgkqhkiG9w0BAQEF", "Zq8vLr2mXw4kTp9sQ1xB").replace("\n", "\\n") + '"\n', "SECRET"),
    # Without a body there is nothing to look for in the history.
    (_pem(), "SECRET"),
])
def test_a_private_key_is_told_apart_by_its_body(tmp_path, local, rule):
    repo = _repo(tmp_path)
    _commit(repo, "old.pem", _pem("MIIEvQIBADANBgkqhkiG9w0BAQEF", "Zq8vLr2mXw4kTp9sQ1xB"))
    (repo / "config.yaml").write_text(local, encoding="utf-8")
    assert _marked(repo / "config.yaml") == [(rule, 1)]


def test_values_are_found_across_the_chunks_of_a_big_file(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    monkeypatch.setattr(git_status, "_CHUNK_BYTES", 32)
    _commit(repo, "big.txt", "x" * 50 + " " + TOKEN_LINE.split('"')[1] + " " + "y" * 200)
    (repo / "config.yaml").write_text(TOKEN_LINE, encoding="utf-8")
    assert _marked(repo / "config.yaml") == [("SECRET", 1)]


def test_history_that_cannot_be_read_whole_keeps_the_severity(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    (repo / "config.yaml").write_text(TOKEN_LINE, encoding="utf-8")
    assert _marked(repo / "config.yaml") == [("SECRET-LOCAL", 1)]

    blob = subprocess.run(["git", "rev-parse", "HEAD:app.py"], cwd=repo, check=True, capture_output=True)
    name = blob.stdout.decode().strip()
    (repo / ".git" / "objects" / name[:2] / name[2:]).unlink()
    assert _marked(repo / "config.yaml") == [("SECRET", 1)]


def test_a_search_that_takes_too_long_keeps_the_severity(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    (repo / "config.yaml").write_text(TOKEN_LINE, encoding="utf-8")

    def expired(delay, function):
        # The time limit, already over when the search starts.
        return SimpleNamespace(start=function, cancel=lambda: None)

    monkeypatch.setattr(git_status.threading, "Timer", expired)
    assert _marked(repo / "config.yaml") == [("SECRET", 1)]


def test_repository_without_commits(tmp_path):
    repo = tmp_path / "project"
    repo.mkdir()
    _git(repo, "init", "-q")
    (repo / ".gitignore").write_text("config.yaml\n", encoding="utf-8")
    (repo / "config.yaml").write_text(TOKEN_LINE, encoding="utf-8")
    assert _marked(repo / "config.yaml") == [("SECRET-LOCAL", 1)]


def test_every_path_to_the_same_local_file_is_local(tmp_path):
    # Monorepo: web/.env -> ../.env.
    repo = _repo(tmp_path)
    (repo / ".gitignore").write_text(".env\n", encoding="utf-8")
    (repo / ".env").write_text(TOKEN_LINE, encoding="utf-8")
    (repo / "web").mkdir()
    (repo / "web" / ".env").symlink_to("../.env")
    paths = {str(repo / ".env"), str(repo / "web" / ".env")}
    assert local_only(sorted(paths)) == paths
    report, code = run_pipeline(str(repo), output_dir=str(tmp_path / "out"), prefer_bandit=False,
                                check_vulnerabilities=False)
    assert code == 0 and _secrets_stage(report)["local_secrets"] == 2


# --- What was asked to be audited --------------------------------------------------------------

@pytest.mark.parametrize("ignore", ["public/\n", "public/*\n!public/.gitkeep\n"])
@pytest.mark.parametrize("target", ["public", "public/config.json", "public/assets"])
def test_a_build_folder_given_as_the_target_still_fails(tmp_path, ignore, target):
    # Scanned on purpose, probably right before publishing it: that git ignores it means nothing.
    from agentes.cli import main

    repo = _repo(tmp_path)
    (repo / ".gitignore").write_text(ignore, encoding="utf-8")
    (repo / "public" / "assets").mkdir(parents=True)
    for name in ("config.json", "assets/config.json"):
        (repo / "public" / name).write_text("{" + TOKEN_LINE.strip().replace("github_token", '"github_token"') + "}\n",
                                            encoding="utf-8")
    assert main(["secrets", str(repo / target), "--no-color"]) == 1
    _, code = run_pipeline(str(repo / target), output_dir=str(tmp_path / "out"), prefer_bandit=False,
                           check_vulnerabilities=False)
    assert code == 1
    # Found while auditing the whole project, they are local files like any other.
    assert main(["secrets", str(repo), "--no-color"]) == 0


def test_a_folder_that_git_does_not_ignore_can_be_the_target(tmp_path):
    repo = _repo(tmp_path)
    (repo / "service").mkdir()
    (repo / "service" / "config.yaml").write_text(TOKEN_LINE, encoding="utf-8")
    path = str(repo / "service" / "config.yaml")
    assert local_only([path], target=str(repo / "service")) == {path}
    assert local_only([path], target=str(tmp_path)) == {path}
    assert local_only([path], target=path) == set()


# --- The same secret, seen by the static analysis ----------------------------------------------

LOCAL_SETTINGS = '''"""Local settings."""
DB_PASSWORD = "hunter2-Zq8vLr2mXw4k"
SERVICES = {
    "name": "db",
    "token": "Xw4k-Lr2m-Zq8v-77",
}
'''


def _python_repo(tmp_path):
    repo = _repo(tmp_path)
    (repo / ".gitignore").write_text("local_settings.py\n", encoding="utf-8")
    (repo / "local_settings.py").write_text(LOCAL_SETTINGS, encoding="utf-8")
    return repo


def _hardcoded(report):
    return {(f["line"], f["rule_id"], f["level"]) for f in report["findings"] if "hardcoded secret" in f["message"]}


def test_hardcoded_secret_in_a_local_python_file_does_not_fail(tmp_path, capsys):
    from agentes.cli import main

    repo = _python_repo(tmp_path)
    report, code = run_pipeline(str(repo), output_dir=str(tmp_path / "out"), prefer_bandit=False,
                                check_vulnerabilities=False)
    assert code == 0, [f for f in report["findings"] if f["level"] == "HIGH"]
    assert _hardcoded(report) == {(2, "SAST-LOW", "LOW"), (3, "SAST-LOW", "LOW")}
    assert main(["analyze", str(repo), "--no-bandit", "--fail-on-high", "--offline", "--no-color",
                 "-o", str(tmp_path / "out")]) == 0
    capsys.readouterr()


def test_hardcoded_secret_of_a_local_python_file_that_is_in_the_history_fails(tmp_path):
    # Reported at the line where the dict starts, not at the line of the value.
    repo = _python_repo(tmp_path)
    _commit(repo, "old.py", 'connect("Xw4k-Lr2m-Zq8v-77")\n')
    _commit(repo, "old.py", "")
    report, code = run_pipeline(str(repo), output_dir=str(tmp_path / "out"), prefer_bandit=False,
                                check_vulnerabilities=False)
    assert code == 1
    assert _hardcoded(report) == {(2, "SAST-LOW", "LOW"), (3, "SAST-HIGH", "HIGH")}


def test_hardcoded_secret_with_escapes_is_found_as_it_was_written(tmp_path):
    repo = _repo(tmp_path)
    (repo / ".gitignore").write_text("local_settings.py\n", encoding="utf-8")
    source = 'DB_PASSWORD = "Zq8v\\tLr2m\\\\Xw4k"\n'
    _commit(repo, "settings.py", source)
    _commit(repo, "settings.py", "")
    (repo / "local_settings.py").write_text(source, encoding="utf-8")
    findings = [f for f in audits.sast([str(repo / "local_settings.py")], prefer_bandit=False) if f.level == "HIGH"]
    assert findings and audits.mark_local_secrets(findings) == findings


def test_other_findings_in_a_local_python_file_keep_their_severity(tmp_path):
    repo = _repo(tmp_path)
    (repo / ".gitignore").write_text("local_settings.py\n", encoding="utf-8")
    (repo / "local_settings.py").write_text("import subprocess\nsubprocess.run(input(), shell=True)\n",
                                             encoding="utf-8")
    findings = audits.sast([str(repo / "local_settings.py")], prefer_bandit=False)
    assert any(f.level == "HIGH" for f in findings)
    assert audits.mark_local_secrets(findings) == findings
