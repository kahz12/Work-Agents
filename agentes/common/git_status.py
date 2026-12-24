"""
Whether files of the audited project, and the values in them, only exist on this machine,
according to git.

A secret in a file that git ignores and has never committed (a local `config.yaml`, a
`.env`) does not reach the repository: it is still worth knowing about, but it is not a leak.
Every question is answered conservatively: without git, outside a repository, or when git
refuses to work on it, no file counts as local, so every finding keeps its severity.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import threading
from typing import IO, AbstractSet, Callable, Dict, Iterable, List, Mapping, Optional, Set

# The audited repository is untrusted: its own configuration must not get to run commands.
# core.fsmonitor names a program git runs when it reads the index, and log.showSignature runs
# gpg.program for every signed commit; the hooks are disabled for good measure. Git's own
# "dubious ownership" check stays on, and refusing counts as "not local".
# The other options keep the repository from hiding part of its history from 'git log'.
_SAFE_CONFIG = ("-c", "core.fsmonitor=false", "-c", f"core.hooksPath={os.devnull}",
                "-c", "log.showSignature=false", "-c", "log.follow=false",
                "-c", "log.showRoot=true", "-c", "log.diffMerges=separate")
# Inherited variables that would point git at another repository, index or configuration.
_REPOSITORY_ENV = ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
                   "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_CONFIG", "GIT_CONFIG_PARAMETERS",
                   "GIT_CONFIG_COUNT", "GIT_NAMESPACE", "GIT_CEILING_DIRECTORIES")
# A partial clone downloads the objects it lacks when git needs them, and the repository chooses
# the program that does it (remote.<name>.uploadpack, core.sshCommand, an ext:: URL). Git 2.45+
# has a switch for it; allowing no protocol at all has the same effect in older versions. A
# missing object is then an error, and counts as "not local".
# Replacement refs and grafts would show a history other than the one that gets published.
_SAFE_ENV = {"GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0", "LC_ALL": "C",
             "GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": "none",
             "GIT_NO_REPLACE_OBJECTS": "1", "GIT_GRAFT_FILE": os.devnull}
_TIMEOUT = 15
# Reading every object of the history takes longer: a few seconds per gigabyte.
_HISTORY_TIMEOUT = 60
_CHUNK_BYTES = 4 * 1024 * 1024
# How much of a chunk is kept for the next one, besides the longest value: what comes before a
# value tells whether it is written as a credential.
_CONTEXT_BYTES = 256

# Whether some content shows a value: (content, value) -> bool.
ShownIn = Callable[[bytes, str], bool]


def _git_env() -> Dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in _REPOSITORY_ENV and not k.startswith("GIT_CONFIG_")}
    env.update(_SAFE_ENV)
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


def _has_full_history(git: str, top: str) -> bool:
    """False in a shallow clone, where a missing commit proves nothing about what was published."""
    proc = _git(git, top, ["rev-parse", "--is-shallow-repository"])
    # Compared with "false": a git older than 2.15 does not know the option and echoes it back.
    return proc is not None and proc.returncode == 0 and proc.stdout.strip() == "false"


def _local_in_repo(git: str, top: str, paths: List[str]) -> Set[str]:
    """The paths (relative to top) that git ignores, does not track and has no commit of."""
    if not _has_full_history(git, top):
        return set()
    # check-ignore leaves tracked files out of its answer: a tracked file is not subject to .gitignore.
    proc = _git(git, top, ["check-ignore", "-z", "--stdin"], stdin="\0".join(paths) + "\0")
    # Exit code 1 means "none of them is ignored"; anything else but 0 is an error.
    if proc is None or proc.returncode not in (0, 1):
        return set()
    ignored = {p for p in proc.stdout.split("\0") if p}
    if not ignored:
        return set()
    # A file deleted and ignored later still has its old content in the history, so it is not local.
    # --full-history: by default git log skips the merged branches that added and removed it.
    # -m: nor does it list the files of a merge, which may add some of its own.
    proc = _git(git, top, ["log", "--all", "--full-history", "-m", "--no-show-signature", "--no-renames",
                           "--format=", "--name-only", "-z", "--",
                           *sorted(f":(literal){p}" for p in ignored)])
    if proc is None or proc.returncode != 0:
        return set()
    committed = {p.strip("\n") for p in proc.stdout.split("\0") if p.strip("\n")}
    return ignored - committed


def _by_repository(git: str, paths: Iterable[str]) -> Dict[str, Dict[str, List[str]]]:
    """
    {toplevel: {path relative to it: paths as given}}, without the files outside a repository.
    Several paths can lead to the same file through symbolic links.
    """
    by_repo: Dict[str, Dict[str, List[str]]] = {}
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
        by_repo.setdefault(top, {}).setdefault(relative.replace(os.sep, "/"), []).append(path)
    return by_repo


def _is_ignored_target(git: str, target: str) -> bool:
    """
    Whether git ignores a file, or whatever is put in a folder ('public/', but also 'public/*').
    False for the top of a repository and outside of one.
    """
    real = os.path.realpath(target)
    is_folder = os.path.isdir(real)
    directory = real if is_folder else os.path.dirname(real)
    top = _toplevel(git, directory) if os.path.isdir(directory) else None
    if top is None or real == top:
        return False
    relative = os.path.relpath(real, top).replace(os.sep, "/")
    # A folder is judged by a file that is not there: the rules for its contents apply to it.
    probe = f"{relative}/agentes-probe" if is_folder else relative
    proc = _git(git, top, ["check-ignore", "-q", "--stdin", "-z"], stdin=probe + "\0")
    return proc is None or proc.returncode != 1


def local_only(paths: Iterable[str], target: Optional[str] = None) -> Set[str]:
    """
    The paths, as given, of the files that git ignores and has never committed in any branch,
    tag or stash. Files outside a repository, or in one git refuses to read, are left out.

    target: the file or folder being audited. When git ignores it, no file counts as local:
    build output is ignored too, and whoever audits it on purpose is about to publish it.
    """
    git = shutil.which("git")
    if git is None or (target is not None and _is_ignored_target(git, target)):
        return set()
    return {path for top, files in _by_repository(git, paths).items()
            for relative in _local_in_repo(git, top, sorted(files))
            for path in files.get(relative, ())}


def _find_in_objects(stream: IO[bytes], pending: Set[str], shown_in: ShownIn) -> bool:
    """
    Take out of pending the values that appear in the output of 'git cat-file --batch'. Stops
    when none is left. False when an object is missing or the output is cut short.
    """
    overlap = max(len(v.encode("utf-8")) for v in pending) + _CONTEXT_BYTES
    while pending:
        header = stream.readline()
        if not header:
            return True
        fields = header.split()   # <name> <type> <size>, or <name> missing
        if len(fields) != 3:
            return False
        left = int(fields[2])
        tail = b""
        while left:
            chunk = stream.read(min(left, _CHUNK_BYTES))
            if not chunk:
                return False
            left -= len(chunk)
            data = tail + chunk
            pending.difference_update([v for v in pending if shown_in(data, v)])
            tail = data[-overlap:]
        stream.read(1)   # the newline after each object
    return True


def _published_in_repo(git: str, top: str, values: AbstractSet[str], shown_in: ShownIn) -> Set[str]:
    """The values that some object of the history, or of the index, shows. All of them if it cannot be read."""
    if not values or not _has_full_history(git, top):
        return set(values)
    pending = set(values)
    # The values are looked for here and not with 'git log -S', which would leave them in the
    # process list. Commits and tags are read too: a message can hold a secret.
    commands = (["rev-list", "--all", "--indexed-objects", "--objects", "--no-object-names"],
                ["cat-file", "--batch", "--buffer"])
    running: List[subprocess.Popen] = []

    def stop() -> None:
        for proc in running:
            proc.kill()

    timer = threading.Timer(_HISTORY_TIMEOUT, stop)
    timer.daemon = True
    try:
        for args in commands:
            running.append(subprocess.Popen(
                [git, *_SAFE_CONFIG, *args], cwd=top, stdin=running[-1].stdout if running else subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=_git_env()))
        timer.start()
        listing, reader = running
        if listing.stdout is None or reader.stdout is None:
            return set(values)
        listing.stdout.close()   # only the reader keeps it, so the listing ends if the reader does
        complete = _find_in_objects(reader.stdout, pending, shown_in)
        if pending and not (complete and reader.wait() == 0 and listing.wait() == 0):
            return set(values)
        return set(values) - pending
    except (OSError, ValueError):
        return set(values)
    finally:
        timer.cancel()
        stop()
        for proc in running:
            if proc.stdout is not None:
                proc.stdout.close()
            proc.wait()


def published_values(values: Mapping[str, AbstractSet[str]], shown_in: ShownIn) -> Dict[str, Set[str]]:
    """
    Of the values each file holds ({path: values}), those that are in the history of its
    repository, whatever the file they were committed in: a file renamed when it was made local,
    or a token moved from the code to a local file, still have the value in an old commit.
    A value counts as published when the history cannot be read whole.
    """
    result = {path: set(held) for path, held in values.items()}
    git = shutil.which("git")
    if git is None:
        return result
    for top, files in _by_repository(git, values).items():
        paths = [path for same_file in files.values() for path in same_file]
        found = _published_in_repo(git, top, set().union(*(values[p] for p in paths)), shown_in)
        for path in paths:
            result[path] &= found
    return result
