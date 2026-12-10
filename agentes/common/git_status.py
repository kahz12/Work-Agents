"""
Whether files of the audited project only exist on this machine, according to git.

A secret in a file that git ignores and has never committed (a local `config.yaml`, a
`.env`) does not reach the repository: it is still worth knowing about, but it is not a leak.
Every question is answered conservatively: without git, outside a repository, or when git
refuses to work on it, no file counts as local, so every finding keeps its severity.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from typing import Dict, Iterable, List, Optional, Set

# The audited repository is untrusted: its own configuration must not get to run commands.
# core.fsmonitor names a program git runs when it reads the index; the hooks are disabled for
# good measure. Git's own "dubious ownership" check stays on, and refusing counts as "not local".
_SAFE_CONFIG = ("-c", "core.fsmonitor=false", "-c", f"core.hooksPath={os.devnull}")
# Inherited variables that would point git at another repository, index or configuration.
_REPOSITORY_ENV = ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
                   "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_CONFIG", "GIT_CONFIG_PARAMETERS",
                   "GIT_CONFIG_COUNT", "GIT_NAMESPACE", "GIT_CEILING_DIRECTORIES")
_TIMEOUT = 15


def _git_env() -> Dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in _REPOSITORY_ENV and not k.startswith("GIT_CONFIG_")}
    env.update(GIT_TERMINAL_PROMPT="0", GIT_OPTIONAL_LOCKS="0", LC_ALL="C")
    return env


def _git(git: str, cwd: str, args: List[str], stdin: Optional[str] = None) -> Optional[subprocess.CompletedProcess]:
    """Run git in cwd. None when it cannot be started or does not finish in time."""
    try:
        # No shell, and paths never sit where git reads options: they go after "--" or on stdin.
        return subprocess.run(
            [git, *_SAFE_CONFIG, *args], cwd=cwd, input=stdin, capture_output=True, text=True,
            timeout=_TIMEOUT, env=_git_env(),
        )
    except (OSError, subprocess.SubprocessError, ValueError):
        return None


def _toplevel(git: str, directory: str) -> Optional[str]:
    proc = _git(git, directory, ["rev-parse", "--show-toplevel"])
    if proc is None or proc.returncode != 0 or not proc.stdout.strip():
        return None
    return os.path.realpath(proc.stdout.strip())


def _local_in_repo(git: str, top: str, paths: List[str]) -> Set[str]:
    """The paths (relative to top) that git ignores, does not track and has no commit of."""
    # check-ignore leaves tracked files out of its answer: a tracked file is not subject to .gitignore.
    proc = _git(git, top, ["check-ignore", "-z", "--stdin"], stdin="\0".join(paths) + "\0")
    # Exit code 1 means "none of them is ignored"; anything else but 0 is an error.
    if proc is None or proc.returncode not in (0, 1):
        return set()
    ignored = {p for p in proc.stdout.split("\0") if p}
    if not ignored:
        return set()
    # A file deleted and ignored later still has its old content in the history, so it is not local.
    proc = _git(git, top, ["log", "--all", "--no-renames", "--format=", "--name-only", "-z", "--",
                           *sorted(f":(literal){p}" for p in ignored)])
    if proc is None or proc.returncode != 0:
        return set()
    committed = {p.strip("\n") for p in proc.stdout.split("\0") if p.strip("\n")}
    return ignored - committed


def local_only(paths: Iterable[str]) -> Set[str]:
    """
    The paths, as given, of the files that git ignores and has never committed in any branch,
    tag or stash. Files outside a repository, or in one git refuses to read, are left out.
    """
    git = shutil.which("git")
    if git is None:
        return set()
    by_repo: Dict[str, Dict[str, str]] = {}   # toplevel -> {path relative to it: path as given}
    toplevels: Dict[str, Optional[str]] = {}
    for path in dict.fromkeys(paths):
        real = os.path.realpath(path)
        directory = os.path.dirname(real)
        if directory not in toplevels:
            toplevels[directory] = _toplevel(git, directory) if os.path.isdir(directory) else None
        top = toplevels[directory]
        if top is None:
            continue
        relative = os.path.relpath(real, top)
        if relative.startswith(os.pardir + os.sep):
            continue
        by_repo.setdefault(top, {})[relative.replace(os.sep, "/")] = path
    local: Set[str] = set()
    for top, files in by_repo.items():
        local.update(files[rel] for rel in _local_in_repo(git, top, sorted(files)) if rel in files)
    return local
