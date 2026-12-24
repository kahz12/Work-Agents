"""
Unit tests for the single-purpose agent modules: the Markdown reference, the log auditor, the
Mermaid diagram, the Dockerfile audit and the refactoring recommendations.
"""
import os
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from agentes.docs.markdown_doc_generator import MarkdownDocGenerator  # noqa: E402
from agentes.hardening.container_hardening import ContainerHardening  # noqa: E402
from agentes.refactor.architecture_diagram import ArchitectureDiagramGenerator  # noqa: E402
from agentes.refactor.refactor_suggester import EXCELLENT, RefactorSuggester  # noqa: E402
from agentes.sre.log_anomaly_auditor import LogAnomalyAuditor  # noqa: E402

# --- Markdown reference ----------------------------------------------------------------------

def _markdown(tmp_path, source):
    src = tmp_path / "store.py"
    src.write_text(source, encoding="utf-8")
    out = tmp_path / "docs" / "ref" / "store.md"     # folders that do not exist yet
    assert MarkdownDocGenerator.generate_module_docs(str(src), str(out)) == str(out)
    return out.read_text(encoding="utf-8")


def test_markdown_reference_lists_classes_methods_and_functions(tmp_path):
    doc = _markdown(tmp_path, (
        '"""Key-value storage."""\n'
        'LIMIT = 10\n'
        'class Store:\n'
        '    """In-memory store."""\n'
        '    SIZE = 1\n'
        '    def get(self, key):\n'
        '        """Return a value."""\n'
        '    async def close(self):\n'
        '        pass\n'
        'def helper(x, y):\n'
        '    """Help."""\n'
    ))
    assert doc.startswith("# Technical Documentation: `store.py`")
    assert "## Overview\nKey-value storage." in doc
    assert "### Class `class Store`\n> In-memory store." in doc
    assert "- **`get(self, key)`**: Return a value." in doc
    assert "- **`close(self)`**: No docstring." in doc          # async methods count too
    assert "- **`helper(x, y)`**: Help." in doc
    assert "SIZE" not in doc and "LIMIT" not in doc             # only callables are listed
    assert "*No classes found" not in doc and "*No module-level functions" not in doc


def test_markdown_signatures_show_every_kind_of_parameter(tmp_path):
    doc = _markdown(tmp_path, (
        "def f(a, /, b, *args, c, **kw):\n    pass\n"
        "def g(x, *, y=1):\n    pass\n"
    ))
    assert "- **`f(a, /, b, *args, c, **kw)`**: No docstring." in doc
    assert "- **`g(x, *, y)`**: No docstring." in doc


def test_markdown_keeps_every_paragraph_of_a_docstring_in_its_place(tmp_path):
    doc = _markdown(tmp_path, (
        "class Store:\n"
        '    """In-memory store.\n\n    Not thread-safe.\n    """\n'
        "    def get(self, key):\n"
        '        """Return a value.\n\n        None when missing.\n        """\n'
    ))
    # Every line of the quote is marked, and later lines of a list item are indented.
    assert "> In-memory store.\n>\n> Not thread-safe." in doc
    assert "- **`get(self, key)`**: Return a value.\n\n  None when missing." in doc


def test_markdown_reference_says_when_there_is_nothing_to_document(tmp_path):
    doc = _markdown(tmp_path, "LIMIT = 10\n")
    assert "No module documentation." in doc
    assert "*No classes found in this file.*" in doc
    assert "*No module-level functions found.*" in doc


def test_markdown_reference_of_a_missing_source_writes_nothing(tmp_path):
    out = tmp_path / "ref.md"
    assert MarkdownDocGenerator.generate_module_docs(str(tmp_path / "missing.py"), str(out)) == ""
    assert not out.exists()


# --- Log anomalies ---------------------------------------------------------------------------

def test_log_auditor_reports_each_incident_once(tmp_path):
    log = tmp_path / "app.log"
    log.write_text(
        "INFO service started\n"
        "\n"
        "Traceback (most recent call last):\n"
        '10.0.0.1 - - "GET /api HTTP/1.1" 503 12\n'
        "java.lang.OutOfMemoryError: Java heap space\n"
        "WARN Authentication failed for user admin\n"
        "ERROR ConnectionRefusedError: [Errno 111] Connection refused\n"
        "MemoryError raised while printing Traceback (most recent call last)\n"
        '10.0.0.1 - - "GET /api HTTP/1.1" 200 12\n',
        encoding="utf-8",
    )
    findings = LogAnomalyAuditor.audit_log_file(str(log))
    # Blank lines are skipped but still counted, and a line that matches several patterns is
    # reported once, for the first one (line 8: the traceback, not the memory error).
    assert [(line, level) for line, level, _, _ in findings] == [
        (3, "CRITICAL"), (4, "HIGH"), (5, "CRITICAL"), (6, "MEDIUM"), (7, "HIGH"), (8, "CRITICAL"),
    ]
    assert "Traceback" in findings[-1][2]
    assert findings[2][3] == "java.lang.OutOfMemoryError: Java heap space"


def test_log_auditor_truncates_long_lines(tmp_path):
    log = tmp_path / "app.log"
    log.write_text("x" * 100 + " TimeoutError\n", encoding="utf-8")
    [(_, _, _, snippet)] = LogAnomalyAuditor.audit_log_file(str(log))
    assert snippet == "x" * 80 + "..."


def test_log_auditor_reports_files_it_cannot_read(tmp_path):
    missing = tmp_path / "missing.log"
    assert LogAnomalyAuditor.audit_log_file(str(missing)) == [
        (0, "ERROR", "N/A", f"Log file '{missing}' not found.")]
    [(line, level, _, message)] = LogAnomalyAuditor.audit_log_file(str(tmp_path))   # a directory
    assert (line, level) == (0, "ERROR") and message.startswith("Could not process the log file:")


# --- Mermaid class diagram -------------------------------------------------------------------

def test_mermaid_diagram_draws_classes_and_inheritance(tmp_path):
    src = tmp_path / "shapes.py"
    src.write_text(
        "class Shape:\n"
        "    def area(self): ...\n"
        "class Square(Shape):\n"
        "    async def draw(self): ...\n",
        encoding="utf-8",
    )
    diagram = ArchitectureDiagramGenerator.generate_mermaid_diagram(str(src))
    assert diagram.splitlines() == [
        "classDiagram",
        "    class Shape {",
        "        +area()",
        "    }",
        "    class Square {",
        "        +draw()",
        "    }",
        "    Shape <|-- Square",
    ]


def test_mermaid_diagram_draws_dotted_and_subscripted_bases(tmp_path):
    src = tmp_path / "repos.py"
    src.write_text(
        "import abc\n"
        "class Shape(abc.ABC): ...\n"
        "class UserRepo(BaseRepo[User]): ...\n"
        "class Point(namedtuple('Point', 'x y')): ...\n",   # computed at runtime: no name to draw
        encoding="utf-8",
    )
    arrows = [line for line in ArchitectureDiagramGenerator.generate_mermaid_diagram(str(src)).splitlines()
              if "<|--" in line]
    assert arrows == ["    ABC <|-- Shape", "    BaseRepo <|-- UserRepo"]


def test_mermaid_diagram_errors_are_mermaid_comments(tmp_path):
    assert ArchitectureDiagramGenerator.generate_mermaid_diagram(str(tmp_path / "missing.py")) == \
        "%% File not found %%"
    broken = tmp_path / "broken.py"
    broken.write_text("def f(:\n", encoding="utf-8")
    diagram = ArchitectureDiagramGenerator.generate_mermaid_diagram(str(broken))
    assert diagram.startswith("%% Could not generate the diagram:") and diagram.endswith("%%")


# --- Dockerfile audit ------------------------------------------------------------------------

def _dockerfile(tmp_path, body):
    path = tmp_path / "Dockerfile"
    path.write_text(body, encoding="utf-8")
    return ContainerHardening.audit_dockerfile(str(path))


def test_dockerfile_audit_flags_each_bad_practice(tmp_path):
    findings = _dockerfile(tmp_path, (
        "# Comments are skipped, even one that says sudo or chmod 777\n"
        "\n"
        "FROM\n"
        "FROM python:latest\n"
        "FROM python\n"
        "USER\n"
        "RUN sudo apt-get update\n"
        "RUN chmod 777 /app\n"
        "USER appuser\n"
    ))
    assert [(line, level) for line, level, _ in findings] == [
        (3, "HIGH"), (4, "MEDIUM"), (5, "MEDIUM"), (6, "HIGH"), (7, "HIGH"), (8, "HIGH"),
    ]
    messages = [message for _, _, message in findings]
    assert "Malformed 'FROM'" in messages[0]
    assert "no pinned tag" in messages[1] and "no pinned tag" in messages[2]
    assert "no user given" in messages[3]
    assert "sudo" in messages[4] and "chmod 777" in messages[5]


def test_dockerfile_without_user_runs_as_root(tmp_path):
    assert _dockerfile(tmp_path, "FROM python:3.12-slim\nCMD [\"python3\"]\n") == [
        (0, "HIGH", "The Dockerfile has no 'USER <non_root_user>' instruction. The container will "
                    "run as root by default.")]


def test_dockerfile_audit_of_a_missing_file(tmp_path):
    missing = tmp_path / "Dockerfile"
    assert ContainerHardening.audit_dockerfile(str(missing)) == [
        (0, "ERROR", f"Dockerfile '{missing}' does not exist.")]


def test_the_hardened_dockerfile_passes_its_own_audit(tmp_path):
    path = ContainerHardening.generate_hardened_dockerfile(str(tmp_path / "Dockerfile"))
    assert ContainerHardening.audit_dockerfile(path) == []


UNPINNED = "Base image uses ':latest' or no pinned tag. Specify the exact version."
WORLD_WRITABLE = "Use of 'sudo' or overly broad 'chmod 777' permissions inside the container."


@pytest.mark.parametrize("base", [
    "FROM python:3.12 AS build\nFROM build",                 # an earlier stage
    "FROM python:3.12 AS Build\nFROM build AS final",        # stage names in any case
    "FROM scratch",
    "FROM --platform=linux/amd64 python:3.12-slim",
    "FROM registry.local:5000/team/app:1.4",
    "FROM python@sha256:" + "a" * 64,
])
def test_base_images_that_are_pinned_or_need_no_tag(tmp_path, base):
    assert _dockerfile(tmp_path, base + "\nUSER app\n") == []


@pytest.mark.parametrize("base", [
    "from python",                                           # instructions in any case
    "FROM localhost:5000/app",                               # a registry port is no tag
    "FROM --platform=linux/arm64 python:latest",
])
def test_base_images_without_a_fixed_version(tmp_path, base):
    assert _dockerfile(tmp_path, base + "\nUSER app\n") == [(1, "MEDIUM", UNPINNED)]


@pytest.mark.parametrize("body, flagged", [
    ("ARG BASE=python:3.12\nFROM $BASE", False),
    ('ARG BASE="python:3.12"\nFROM ${BASE} AS build', False),
    ("ARG PY=3.12\nFROM python:${PY}-slim", False),
    ("ARG PY\nFROM python:${PY:-3.12}", False),
    ("ARG PIN=1\nFROM python${PIN:+:3.12}", False),
    ("ARG BASE\nFROM $BASE", False),                   # given with --build-arg: cannot be judged
    ("ARG BASE=python\nFROM $BASE", True),
    ("ARG PY=latest\nFROM python:$PY", True),
    ("ARG PIN\nFROM python${PIN:+:3.12}", True),
    ("ARG REGISTRY=localhost:5000\nFROM $REGISTRY/app", True),
    ("ARG A=1 B=python\nFROM ${B}", True),
])
def test_base_images_from_build_arguments(tmp_path, body, flagged):
    findings = _dockerfile(tmp_path, body + "\nUSER app\n")
    assert findings == ([(2, "MEDIUM", UNPINNED)] if flagged else [])


def test_only_build_arguments_before_the_first_from_reach_a_from(tmp_path):
    # Docker does not apply an ARG declared inside a stage to a later FROM line.
    assert _dockerfile(tmp_path, (
        "ARG BASE=python:3.12\n"
        "FROM python:3.12 AS build\n"
        "ARG BASE=python\n"
        "FROM $BASE\n"
        "USER app\n"
    )) == []


def test_a_user_in_a_build_stage_does_not_make_the_container_non_root(tmp_path):
    findings = _dockerfile(tmp_path, (
        "FROM python:3.12 AS build\n"
        "USER app\n"
        "FROM python:3.12-slim\n"
        'CMD ["app"]\n'
    ))
    assert [(line, level) for line, level, _ in findings] == [(0, "HIGH")]
    assert findings[0][2].startswith("The final stage (FROM on line 3) has no 'USER <non_root_user>'")
    # With no USER anywhere, the message is the usual one.
    findings = _dockerfile(tmp_path, "FROM python:3.12 AS build\nFROM python:3.12-slim\n")
    assert [f[2] for f in findings] == [
        "The Dockerfile has no 'USER <non_root_user>' instruction. The container will run as root by default."]


def test_a_stage_built_from_another_keeps_its_user(tmp_path):
    assert _dockerfile(tmp_path, (
        "FROM python:3.12 AS base\n"
        "USER app\n"
        "FROM base AS test\n"
        "RUN pytest\n"
        "FROM base\n"
        'CMD ["app"]\n'
    )) == []


@pytest.mark.parametrize("command", [
    # setpriv keeps only the capabilities the process needs, which a USER instruction cannot do.
    'ENTRYPOINT ["setpriv", "--reuid=1000", "--regid=1000", "--init-groups", "--"]\nCMD ["app"]',
    'ENTRYPOINT ["setpriv", "--reuid", "app", "--regid", "app", "--", "app"]',
    'ENTRYPOINT ["gosu", "app", "python3", "main.py"]',
    'ENTRYPOINT ["/usr/local/bin/su-exec", "1000:1000", "app"]',
    'CMD runuser -u app -- python3 main.py',
    'CMD exec chpst -u app python3 main.py',
    # The options of the tool end where the command starts, but may come before the user.
    'CMD ["chpst", "-e", "/etc/env", "-u", "app", "python", "-u", "main.py"]',
    'CMD ["chpst", "-Puapp", "main"]',
    'CMD ["runuser", "--shell", "/bin/sh", "--user=app", "--", "python", "-u", "root"]',
    # Every command of a shell form switches, and '&' in a redirection is not an operator.
    'CMD gosu app ./migrate && exec gosu app ./server',
    'CMD gosu app ./server --threads $(nproc) > /var/log/app.log 2>&1',
    'CMD gosu app sh -c "./migrate && ./server"',
    # A shell-form CMD is one argument for the ENTRYPOINT, which has already switched.
    'ENTRYPOINT ["gosu", "app"]\nCMD ./migrate && ./server',
    'ENTRYPOINT ["tini", "--"]\nCMD gosu app ./migrate; gosu app ./server',
    'CMD ["s6-setuidgid", "app", "app"]',
    # An init wrapper first, then CMD appended to an exec-form ENTRYPOINT.
    'ENTRYPOINT ["tini", "-g", "--"]\nCMD ["gosu", "app", "app"]',
    'ENTRYPOINT ["dumb-init", "--", "gosu", "app"]\nCMD ["app"]',
    # Continued over several lines, with a comment and a blank line in between.
    'ENTRYPOINT ["setpriv", \\\n  # drop to the service user\n\n  "--reuid=1000", "--"]',
])
def test_dropping_privileges_in_the_entrypoint_counts_as_a_user(tmp_path, command):
    assert _dockerfile(tmp_path, f"FROM python:3.12-slim\n{command}\n") == []


@pytest.mark.parametrize("command", [
    'ENTRYPOINT ["gosu", "root", "app"]',
    'ENTRYPOINT ["setpriv", "--regid=1000", "--", "app"]',
    'ENTRYPOINT ["setpriv", "--reuid=0", "--", "app"]',
    # A variable cannot be judged here: its value comes from the build or the runtime.
    'ENTRYPOINT ["gosu", "$APP_USER", "app"]',
    'ENTRYPOINT ["python3", "-m", "gosu"]',
    # An option of the program that is run is not one of the tool.
    'CMD ["chpst", "-e", "/etc/env", "python", "-u", "main.py"]',
    'CMD ["runuser", "python", "-u", "main.py"]',
    'CMD ["setpriv", "--regid", "1000", "app", "--reuid=1000"]',
    'CMD ["chpst", "-u"]',
    'CMD ["chpst", "-u", "app", "-u", "root", "main"]',
    'CMD ["chpst", "--unknown", "-u", "app", "main"]',
    # In a shell form, what comes after the first command still runs as root.
    'CMD gosu app ./migrate && ./server',
    'CMD gosu app ./migrate; ./server',
    'CMD gosu app ./migrate || ./server',
    'CMD gosu app ./worker & ./server',
    'CMD gosu app ./producer | ./consumer',
    'CMD gosu app ./migrate&&./server',
    'ENTRYPOINT ["tini", "--"]\nCMD gosu app ./migrate && ./server',
    # A shell-form ENTRYPOINT ignores CMD, so the gosu in CMD never runs.
    'ENTRYPOINT run.sh\nCMD ["gosu", "app", "app"]',
    'ENTRYPOINT ["gosu", "app", "app"',
])
def test_entrypoints_that_keep_root_are_still_reported(tmp_path, command):
    findings = _dockerfile(tmp_path, f"FROM python:3.12-slim\n{command}\n")
    assert [(line, level) for line, level, _ in findings] == [(0, "HIGH")]


def test_a_stage_built_from_another_keeps_its_entrypoint(tmp_path):
    assert _dockerfile(tmp_path, (
        "FROM python:3.12 AS base\n"
        'ENTRYPOINT ["gosu", "app"]\n'
        "FROM base\n"
        'CMD ["app"]\n'
    )) == []
    # An ENTRYPOINT in a build stage does not reach a final stage started from another image.
    findings = _dockerfile(tmp_path, (
        "FROM python:3.12 AS build\n"
        'ENTRYPOINT ["gosu", "app"]\n'
        "FROM python:3.12-slim\n"
        'CMD ["app"]\n'
    ))
    assert [(line, level) for line, level, _ in findings] == [(0, "HIGH")]


def test_instructions_are_read_in_any_case_and_with_tabs(tmp_path):
    findings = _dockerfile(tmp_path, "from python:3.12\nuser\troot\n")
    assert [(line, level) for line, level, _ in findings] == [(2, "HIGH"), (0, "HIGH")]
    assert findings[0][2].startswith("Explicit 'USER root'")


def test_a_continued_line_is_not_an_instruction(tmp_path):
    # Line 3 starts with 'from', but it continues the RUN above: no new stage, no base image.
    assert _dockerfile(tmp_path, (
        "FROM python:3.12\n"
        "RUN echo building \\\n"
        "    from source \\\n"
        "    && chmod -R 777 /app\n"
        "USER app\n"
    )) == [(4, "HIGH", WORLD_WRITABLE)]


@pytest.mark.parametrize("command, flagged", [
    ("chmod 777 /app", True),
    ("chmod -R 777 /app", True),
    ("chmod 0777 /app", True),
    ("chmod --recursive -v 777 /app", True),
    ("chmod 755 /app", False),
    ("chmod 1777 /tmp", False),          # the sticky bit is the norm for /tmp
])
def test_world_writable_permissions(tmp_path, command, flagged):
    findings = _dockerfile(tmp_path, f"FROM python:3.12\nRUN {command}\nUSER app\n")
    assert findings == ([(2, "HIGH", WORLD_WRITABLE)] if flagged else [])


# --- Refactoring recommendations -------------------------------------------------------------

def test_clean_code_is_praised_only_when_the_caller_asks():
    assert RefactorSuggester.generate_recommendations({}, []) == [EXCELLENT]
    assert RefactorSuggester.generate_recommendations({}, [], praise_if_clean=False) == []


def test_high_cognitive_complexity_is_a_recommendation():
    [rec] = RefactorSuggester.generate_recommendations({"avg_cognitive_complexity": 12.5}, [])
    assert rec.startswith("[ARCHITECTURE - FAIL FAST]") and "(12.5)" in rec


def test_findings_the_suggester_cannot_word_are_skipped():
    solid = [
        (3, "SRP", "Big class"),                  # not a (line, principle, level, message) tuple
        (5, "LSP", "MEDIUM", "No template"),     # a principle without a template
        (7, "GUARD", "MEDIUM", "Validate the input first."),
    ]
    metrics = {"performance_findings": [
        (0, "AST", "ERROR", "Performance audit error: invalid syntax"),   # the audit failed
        (2, "MEMORY", "readlines"),                                        # malformed
        (9, "HIGH IMPACT - BLOCKING I/O", "HIGH", "time.sleep in async def"),
    ]}
    assert RefactorSuggester.generate_recommendations(metrics, solid, praise_if_clean=False) == [
        "[ARCHITECTURE - FAIL FAST - Line 7] Validate the input first.",
        "[HIGH IMPACT - BLOCKING I/O - Line 9] time.sleep in async def",
    ]
