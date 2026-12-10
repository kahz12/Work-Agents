import os
import re
from typing import Dict, List, Optional, Tuple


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

        A FROM line may use the build arguments declared before the first FROM ('ARG
        BASE=python:3.12', then 'FROM $BASE'): the image is judged with their defaults, and not
        at all when one has none.
        """
        findings = []
        if not os.path.exists(filepath):
            return [(0, "ERROR", f"Dockerfile '{filepath}' does not exist.")]

        with open(filepath, "r", encoding="utf-8") as f:
            lines = f.readlines()

        # Whether a non-root USER was given: in the stage being read, and in each named stage
        # ('FROM python:3.12 AS build' -> 'build'), which a later FROM may start from. Docker
        # matches stage names in any case.
        has_user = user_in_earlier_stage = False
        stage_name = ""
        stages: Dict[str, bool] = {}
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

            if instruction == "ARG" and not final_stage_line:
                # 'ARG NAME', 'ARG NAME=value', 'ARG A=1 B="2"'.
                for declaration in args:
                    name, has_default, default = declaration.partition("=")
                    build_args[name] = default.strip("\"'") if has_default else None

            elif instruction == "FROM":
                if stage_name:
                    stages[stage_name] = has_user
                user_in_earlier_stage = user_in_earlier_stage or has_user
                # Flags come first: 'FROM --platform=linux/amd64 python:3.12 AS build'.
                args = [a for a in args if not a.startswith("--")]
                image = ContainerHardening._expand(args[0], build_args) if args else ""
                stage_name = args[2].lower() if len(args) > 2 and args[1].lower() == "as" else ""
                final_stage_line = idx
                has_user = stages.get((image or "").lower(), False)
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
    def generate_hardened_dockerfile(target_path: str) -> str:
        """
        Write the hardened Dockerfile template to target_path and return the path.
        """
        with open(target_path, "w", encoding="utf-8") as f:
            f.write(ContainerHardening.HARDENED_DOCKERFILE_TEMPLATE)
        return target_path
