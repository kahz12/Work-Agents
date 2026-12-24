import getopt
import json
import os
import re
import shlex
from typing import Dict, List, NamedTuple, Optional, Tuple

# Process supervisors that only forward signals and reap zombies before running the real command.
_INIT_WRAPPERS = frozenset({"tini", "tini-static", "dumb-init", "catatonit"})
# Tools that run the command as another user and take that user as their first positional argument.
_POSITIONAL_DROPPERS = frozenset({"gosu", "su-exec", "s6-setuidgid"})


# Tools that take the user in an option: their short options, as getopt spells them, their long
# ones, and those that name the user.
_OPTION_DROPPERS: Dict[str, Tuple[str, Tuple[str, ...], Tuple[str, ...]]] = {
    "setpriv": ("dhV", (
        "ambient-caps=", "apparmor-profile=", "bounding-set=", "clear-groups", "dump", "egid=", "euid=", "groups=",
        "help", "inh-caps=", "init-groups", "keep-groups", "landlock-access=", "landlock-rule=", "list-caps", "nnp",
        "no-new-privs", "pdeathsig=", "ptracer=", "regid=", "reset-env", "reuid=", "rgid=", "ruid=",
        "seccomp-filter=", "securebits=", "selinux-label=", "version",
    ), ("--reuid",)),
    "runuser": ("c:fg:G:hlmpPTs:u:Vw:", (
        "command=", "fast", "group=", "help", "login", "no-pty", "preserve-environment", "pty", "session-command=",
        "shell=", "supp-group=", "user=", "version", "whitelist-environment=",
    ), ("-u", "--user")),
    "chpst": ("u:U:b:e:/:C:n:l:L:m:d:o:p:f:c:r:t:vVP012", (), ("-u",)),
}


def _shell_commands(text: str) -> List[List[str]]:
    """The commands of a shell line, split at '&&', '||', ';', '|' and '&'. Raises ValueError if it is malformed."""
    lexer = shlex.shlex(text, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    lexer.commenters = ""
    commands: List[List[str]] = [[]]
    for token in lexer:
        # A run of operator characters. In a redirection ('2>&1', '&> file') the '&' ends nothing.
        if set(token) <= set("();<>|&") and set(token) & set(";|&") and not set(token) & set("<>"):
            commands.append([])
        else:
            commands[-1].append(token)
    return [command for command in commands if command]


def _commands(text: str) -> List[List[str]]:
    """
    The argument lists of what a CMD or ENTRYPOINT runs: the JSON array of the exec form, or
    every command of the shell form. Empty when it cannot be read.
    """
    text = text.strip()
    try:
        if not text.startswith("["):
            return _shell_commands(text)
        argv = json.loads(text)
    except ValueError:
        return []
    return [[str(a) for a in argv]] if isinstance(argv, list) and argv else []


def _is_unprivileged(user: str) -> bool:
    """A user literally given and other than root. A variable cannot be judged here."""
    name = user.split(":")[0].strip()
    return bool(name) and "$" not in name and name not in ("root", "0")


def _user_option(tool: str, args: List[str]) -> Optional[str]:
    """
    The user given in the options of a tool. They end where the command it runs starts: in
    'chpst -e /etc/env python -u main.py' the -u belongs to python. None when there is no such
    option, or when one is unknown and the rest cannot be told apart.
    """
    short, long, names = _OPTION_DROPPERS[tool]
    try:
        options, _ = getopt.getopt(args, short, list(long))
    except getopt.GetoptError:
        return None
    # The last one wins when it is repeated.
    return next((value for name, value in reversed(options) if name in names), None)


def _drops_privileges(argv: List[str]) -> bool:
    """
    True when the command starts by switching to an unprivileged user: setpriv --reuid,
    gosu/su-exec/s6-setuidgid USER, runuser -u USER or chpst -u USER, possibly behind an init
    wrapper such as tini or dumb-init. The container starts as root, so it can keep only the
    capabilities it needs before the switch, which a USER instruction does not allow.
    """
    args = list(argv)
    if args and args[0] == "exec":
        args = args[1:]
    while args and os.path.basename(args[0]) in _INIT_WRAPPERS:
        args = args[1:]
        while args and args[0].startswith("-"):
            done = args[0] == "--"
            args = args[1:]
            if done:
                break
    if not args:
        return False
    tool, rest = os.path.basename(args[0]), args[1:]
    if tool in _OPTION_DROPPERS:
        user = _user_option(tool, rest)
    elif tool in _POSITIONAL_DROPPERS:
        user = next((a for a in rest if not a.startswith("-")), None)
    else:
        return False
    return user is not None and _is_unprivileged(user)


class _Stage(NamedTuple):
    """What a build stage leaves to the stages built from it."""

    has_user: bool
    entrypoint: Optional[str]
    cmd: Optional[str]


class ContainerHardening:
    """
    Audits Dockerfiles and generates hardened ones: least privilege, a non-root user and a
    multi-stage build that keeps build tooling out of the runtime image.
    """

    HARDENED_DOCKERFILE_TEMPLATE = """# Hardened Dockerfile (multi-stage build)
# Stage 1: build
FROM python:3.10-slim AS builder
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --user -r requirements.txt

# Stage 2: runtime with minimal privileges (non-root)
FROM python:3.10-slim AS runner
WORKDIR /app

# Unprivileged user and group (UID/GID 10001)
RUN groupadd -g 10001 appgroup && \
    useradd -u 10001 -g appgroup -s /sbin/nologin appuser

# Copy the dependencies installed in the build stage, then the application
COPY --from=builder /root/.local /home/appuser/.local
COPY . /app

# Hand the application files over to the unprivileged user
RUN chown -R appuser:appgroup /app

# Drop root for everything that follows, including the running process
USER appuser
ENV PATH=/home/appuser/.local/bin:$PATH

EXPOSE 8080
CMD ["python3", "main.py"]
"""

    # chmod that gives everyone every permission: 'chmod 777', 'chmod -R 0777', 'chmod --recursive 777'.
    _CHMOD_777_RE = re.compile(r"\bchmod\s+(?:-\S+\s+)*0?777\b")

    @staticmethod
    def _is_pinned(image: str) -> bool:
        """
        Whether a base image names a fixed version: a tag other than 'latest', or a digest.
        The tag follows ':' in the last path component, so in 'localhost:5000/app' the ':' is a
        registry port and there is no tag.
        """
        if "@" in image:
            return True
        name = image.rsplit("/", 1)[-1]
        return ":" in name and name.split(":", 1)[1] != "latest"

    # A build argument in a FROM line: $NAME, ${NAME}, ${NAME:-default} or ${NAME:+alternative}.
    _VARIABLE_RE = re.compile(r"\$(?:\{(\w+)(?::([-+])([^}]*))?\}|(\w+))")

    @staticmethod
    def _expand(text: str, build_args: Dict[str, Optional[str]]) -> Optional[str]:
        """
        text with its build arguments replaced by their defaults, or None when one has no
        default: its value comes from --build-arg, so the image cannot be judged here.
        """
        unknown = False

        def value_of(m: "re.Match[str]") -> str:
            nonlocal unknown
            value = build_args.get(m.group(1) or m.group(4))
            if m.group(2) == "-":
                return value or m.group(3)
            if m.group(2) == "+":
                return m.group(3) if value else ""
            if value is None:
                unknown = True
            return value or ""

        expanded = ContainerHardening._VARIABLE_RE.sub(value_of, text)
        return None if unknown else expanded

    @staticmethod
    def audit_dockerfile(filepath: str) -> List[Tuple[int, str, str]]:
        """
        Audit a Dockerfile for container security bad practices.
        Returns (line, level, message) tuples; line 0 applies to the whole file.

        Instructions are read in any case ('from', 'User'), as Docker does, and a line that
        continues the one before it ('\\' at the end) is part of that instruction, not a new
        one. Each FROM starts a stage that runs as the user of its base: 'scratch' or a registry
        image starts as root, and 'FROM <earlier stage>' keeps that stage's user. What runs is
        the last stage, so a USER in a build stage does not make the container non-root.

        An ENTRYPOINT or CMD that starts by switching to an unprivileged user (setpriv --reuid,
        gosu, su-exec, runuser -u...) counts as a USER: the container keeps root only until
        that switch, which is how it can hand a few capabilities over to the unprivileged
        process.

        A FROM line may use the build arguments declared before the first FROM ('ARG
        BASE=python:3.12', then 'FROM $BASE'): the image is judged with their defaults, and not
        at all when one has none.
        """
        findings = []
        if not os.path.exists(filepath):
            return [(0, "ERROR", f"Dockerfile '{filepath}' does not exist.")]

        with open(filepath, "r", encoding="utf-8") as f:
            lines = f.readlines()

        # Whether a non-root USER was given, and the ENTRYPOINT and CMD: in the stage being read,
        # and in each named stage ('FROM python:3.12 AS build' -> 'build'), which a later FROM
        # may start from. Docker matches stage names in any case.
        has_user = user_in_earlier_stage = False
        entrypoint: Optional[str] = None
        cmd: Optional[str] = None
        stage_name = ""
        stages: Dict[str, _Stage] = {}
        final_stage_line = 0
        continued = False
        build_args: Dict[str, Optional[str]] = {}   # declared before the first FROM: name -> default

        for idx, line in enumerate(lines, 1):
            line_str = line.strip()
            if not line_str or line_str.startswith("#"):
                continue
            starts_instruction = not continued
            continued = line_str.endswith("\\")

            if "sudo" in line_str or ContainerHardening._CHMOD_777_RE.search(line_str):
                findings.append((idx, "HIGH", "Use of 'sudo' or overly broad 'chmod 777' permissions inside the container."))
            if not starts_instruction:
                continue

            parts = line_str.split(None, 1)
            instruction, rest = parts[0].upper(), parts[1] if len(parts) > 1 else ""
            args = rest.split()
            if instruction in ("ENTRYPOINT", "CMD"):
                rest = ContainerHardening._full_instruction(lines, idx)

            if instruction == "ARG" and not final_stage_line:
                # 'ARG NAME', 'ARG NAME=value', 'ARG A=1 B="2"'.
                for declaration in args:
                    name, has_default, default = declaration.partition("=")
                    build_args[name] = default.strip("\"'") if has_default else None

            elif instruction == "FROM":
                if stage_name:
                    stages[stage_name] = _Stage(has_user, entrypoint, cmd)
                user_in_earlier_stage = user_in_earlier_stage or has_user
                # Flags come first: 'FROM --platform=linux/amd64 python:3.12 AS build'.
                args = [a for a in args if not a.startswith("--")]
                image = ContainerHardening._expand(args[0], build_args) if args else ""
                stage_name = args[2].lower() if len(args) > 2 and args[1].lower() == "as" else ""
                final_stage_line = idx
                has_user, entrypoint, cmd = stages.get((image or "").lower(), _Stage(False, None, None))
                if image == "":
                    findings.append((idx, "HIGH", "Malformed 'FROM' instruction with no base image."))
                elif image is not None and image.lower() != "scratch" and image.lower() not in stages \
                        and not ContainerHardening._is_pinned(image):
                    findings.append((idx, "MEDIUM", "Base image uses ':latest' or no pinned tag. Specify the exact version."))

            elif instruction == "USER":
                # Compare the whole argument rather than searching for substrings: 'nonroot'
                # contains 'root' and '1000' contains '0', yet both are fine users.
                user = rest.strip().split(":")[0].strip()
                if not user:
                    findings.append((idx, "HIGH", "'USER' instruction with no user given."))
                elif user in ("root", "0"):
                    findings.append((idx, "HIGH", f"Explicit 'USER {user}'. Do not run containers as root."))
                else:
                    has_user = True

            elif instruction == "ENTRYPOINT":
                entrypoint = rest
            elif instruction == "CMD":
                cmd = rest

        if not has_user and ContainerHardening._starts_unprivileged(entrypoint, cmd):
            has_user = True
        if not has_user:
            if user_in_earlier_stage:
                findings.append((0, "HIGH", f"The final stage (FROM on line {final_stage_line}) has no "
                                            "'USER <non_root_user>' instruction, and a USER in an earlier stage "
                                            "does not carry over. The container will run as root by default."))
            else:
                findings.append((0, "HIGH", "The Dockerfile has no 'USER <non_root_user>' instruction. "
                                            "The container will run as root by default."))

        return findings

    @staticmethod
    def _full_instruction(lines: List[str], idx: int) -> str:
        """
        Arguments of the instruction starting on line idx (1-based), joining the lines it
        continues onto with a trailing '\\'. Blank and comment lines inside it are skipped, as
        Docker does.
        """
        pieces: List[str] = []
        for raw in lines[idx - 1:]:
            text = raw.strip()
            if pieces and (not text or text.startswith("#")):
                continue
            continues = text.endswith("\\")
            pieces.append(text[:-1] if continues else text)
            if not continues:
                break
        parts = " ".join(p.strip() for p in pieces).split(None, 1)
        return parts[1] if len(parts) > 1 else ""

    @staticmethod
    def _starts_unprivileged(entrypoint: Optional[str], cmd: Optional[str]) -> bool:
        """
        Whether everything the container runs switches to an unprivileged user first. With an
        exec-form ENTRYPOINT, CMD is appended to it as arguments; a shell-form one ignores CMD.
        In a shell form every command must switch: in 'gosu app ./migrate && ./server', the
        server runs as root.
        """
        if entrypoint is None:
            commands = _commands(cmd) if cmd is not None else []
        else:
            commands = _commands(entrypoint)
            if commands and entrypoint.lstrip().startswith("[") and cmd is not None:
                wrapper = commands[0]
                # Once the ENTRYPOINT has switched, so has whatever CMD holds.
                if _drops_privileges(wrapper):
                    return True
                commands = [wrapper + command for command in _commands(cmd)]
        return bool(commands) and all(_drops_privileges(command) for command in commands)

    @staticmethod
    def generate_hardened_dockerfile(target_path: str) -> str:
        """
        Write the hardened Dockerfile template to target_path and return the path.
        """
        with open(target_path, "w", encoding="utf-8") as f:
            f.write(ContainerHardening.HARDENED_DOCKERFILE_TEMPLATE)
        return target_path
