"""Category of each finding (security, quality or style) in the JSON report, the SARIF log and the console."""
import json

import pytest

from agentes.common.findings import Finding
from agentes.common.orchestrator import run_pipeline
from agentes.common.reporting import findings_to_sarif
from agentes.common.rules import (
    CATEGORIES,
    QUALITY,
    SECURITY,
    STYLE,
    STYLE_NOTE,
    category,
    count_by_category,
    rule_names,
)
from agentes.quality import static_checker

SHELL_TRUE = "Subprocess started with 'shell=True' (command injection risk)."
BROAD_EXCEPT_REPORTED = static_checker.BROAD_EXCEPT_REPORTED
BROAD_EXCEPT_SILENT_RETURN = static_checker.BROAD_EXCEPT_SILENT_RETURN


@pytest.mark.parametrize("finding, expected", [
    (Finding("a.py", 1, "HIGH", SHELL_TRUE, "SAST-HIGH"), SECURITY),
    (Finding("a.py", 1, "MEDIUM", "Possible TOCTOU race condition: 'os.path.exists' followed by 'open()' for writing.",
             "SAST-MEDIUM"), SECURITY),
    (Finding("a.py", 1, "LOW", "[bandit] Consider possible security implications associated with pickle.", "SAST-LOW"),
     SECURITY),
    (Finding("a.py", 1, "HIGH", "Credential inside a connection URL", "SECRET"), SECURITY),
    (Finding("Dockerfile", 0, "HIGH", "No USER", "DOCKERFILE"), SECURITY),
    (Finding("r.txt", 2, "HIGH", "CVE", "VULN-GHSA-xxxx"), SECURITY),
    (Finding("a.py", 1, "LOW", "Public function 'f' has no docstring.", "SAST-LOW"), STYLE),
    (Finding("a.py", 1, "MEDIUM", "Function 'f' takes 7 arguments (recommended maximum: 5).", "SAST-MEDIUM"), STYLE),
    (Finding("a.py", 1, "MEDIUM", "Use of 'except Exception:'. Catch more specific exceptions instead.",
             "SAST-MEDIUM"), QUALITY),
    (Finding("a.py", 1, "MEDIUM", "Use of 'except Exception: pass', which silences errors.", "SAST-MEDIUM"), QUALITY),
    (Finding("a.py", 1, "LOW", BROAD_EXCEPT_REPORTED, "SAST-LOW"), STYLE),
    (Finding("a.py", 1, "MEDIUM", BROAD_EXCEPT_SILENT_RETURN.format(value="None"), "SAST-MEDIUM"), QUALITY),
    (Finding("a.py", 1, "MEDIUM", "[GUARD] Function 'f' reaches 4 levels", "SOLID-GUARD"), STYLE),
    (Finding("a.py", 1, "MEDIUM", "[SRP] Class 'C' has 26 methods.", "SOLID-SRP"), STYLE),
    (Finding("a.py", 1, "MEDIUM", "[OCP] Function 'f' has 14 'if/elif' branches", "SOLID-OCP"), STYLE),
    (Finding("a.py", 1, "LOW", "[DIP] 'Repo' is instantiated directly inside __init__.", "SOLID-DIP"), STYLE),
    (Finding("a.py", 1, "LOW", "[DATA-CONTRACT] Dataclass 'D' does not set 'slots=True'.", "SOLID-DATA-CONTRACT"),
     STYLE),
    (Finding("a.py", 1, "MEDIUM", "[EXCEPTION-HYGIENE] The 'except' block silences the exception",
             "SOLID-EXCEPTION-HYGIENE"), QUALITY),
    (Finding("a.py", 1, "HIGH", "[STATE-SAFETY] Mutable default argument in 'f'.", "SOLID-STATE-SAFETY"), QUALITY),
    (Finding("config.yaml", 3, "LOW", "Possible embedded secret: token", "SECRET-LOCAL"), SECURITY),
    (Finding("a.py", 1, "MEDIUM", "[MEDIUM IMPACT] concatenation", "PERF"), QUALITY),
    (Finding("ci.yml", 2, "HIGH", "Line 2: YAML parse error", "YAML"), QUALITY),
    (Finding("a.py", 1, "ERROR", "Syntax error: invalid syntax", "SAST-ERROR"), QUALITY),
])
def test_category(finding, expected):
    assert category(finding) == expected


def test_rule_names_include_the_sarif_rule_id():
    f = Finding("a.py", 1, "HIGH", SHELL_TRUE, "SAST-HIGH")
    assert {"sast-shell", "shell", "sast", "sast-high"} <= rule_names(f)


def test_sarif_tags_security_and_severity(tmp_path):
    findings = [
        {"file": "a.py", "line": 3, "level": "HIGH", "rule_id": "SAST-HIGH", "message": SHELL_TRUE},
        {"file": "a.py", "line": 1, "level": "LOW", "rule_id": "SAST-LOW",
         "message": "Public function 'f' has no docstring."},
        {"file": "a.py", "line": 5, "level": "LOW", "rule_id": "SAST-LOW", "message": BROAD_EXCEPT_REPORTED},
        {"file": "a.py", "line": 9, "level": "MEDIUM", "rule_id": "SAST-MEDIUM",
         "message": static_checker.BROAD_EXCEPT},
    ]
    path = findings_to_sarif("T", findings, str(tmp_path / "r.sarif"))
    rules = {r["id"]: r for r in json.loads(open(path, encoding="utf-8").read())["runs"][0]["tool"]["driver"]["rules"]}
    assert rules["SAST-SHELL"]["properties"] == {"tags": ["security"], "security-severity": "8.0"}
    assert rules["SAST-DOCSTRING"]["properties"] == {"tags": ["maintainability", "style"]}
    # The reported broad catch has a rule of its own, so its style tag never lands on the riskier one.
    assert rules["SAST-BROAD-EXCEPT-REPORTED"]["properties"] == {"tags": ["maintainability", "style"]}
    assert rules["SAST-BROAD-EXCEPT"]["properties"] == {"tags": ["maintainability"]}


# shell=True is a security risk, the swallowed exception a quality issue and the missing
# docstring a style suggestion.
APP_WITH_EVERY_CATEGORY = (
    "import subprocess\n\n\n"
    "def run(cmd):\n"
    "    try:\n"
    "        return subprocess.run(cmd, shell=True)\n"
    "    except Exception:\n"
    "        pass\n"
)


def test_pipeline_annotates_and_counts_categories(tmp_path):
    (tmp_path / "app.py").write_text(APP_WITH_EVERY_CATEGORY, encoding="utf-8")
    report, _ = run_pipeline(str(tmp_path), output_dir=str(tmp_path / "out"), prefer_bandit=False,
                             check_vulnerabilities=False)
    assert all(f["category"] in CATEGORIES for f in report["findings"])
    assert report["findings_by_category"] == count_by_category(report["findings"])
    assert all(report["findings_by_category"][key] >= 1 for key in CATEGORIES)
    html = open(report["artifacts"]["html"], encoding="utf-8").read()
    assert "<th>Category</th>" in html and "Code quality" in html
    assert "Style and best practices" in html and STYLE_NOTE in html


def test_html_has_no_style_note_without_style_findings(tmp_path):
    (tmp_path / "app.py").write_text(
        'import subprocess\n\n\ndef run(cmd):\n    """Run it."""\n    return subprocess.run(cmd, shell=True)\n',
        encoding="utf-8")
    report, _ = run_pipeline(str(tmp_path), output_dir=str(tmp_path / "out"), prefer_bandit=False,
                             check_vulnerabilities=False)
    assert report["findings_by_category"][STYLE] == 0
    assert STYLE_NOTE not in open(report["artifacts"]["html"], encoding="utf-8").read()


def test_console_separates_security_quality_and_style(tmp_path, capsys):
    from agentes.cli import main

    (tmp_path / "app.py").write_text(APP_WITH_EVERY_CATEGORY, encoding="utf-8")
    main(["analyze", str(tmp_path), "--no-bandit", "--offline", "--no-color", "-o", str(tmp_path / "r")])
    out = capsys.readouterr().out
    security, quality, style = (out.index("Security ("), out.index("Code quality ("),
                                out.index("Style and best practices ("))
    assert security < quality < style
    assert "shell=True" in out[security:quality]
    assert "has no docstring" in out[style:]
    # The note introduces the style section, before its first finding.
    assert out.index("These are style and best-practice suggestions", style) < out.index("has no docstring", style)

    (tmp_path / "app.py").write_text("def run(cmd):\n    return cmd\n", encoding="utf-8")
    main(["analyze", str(tmp_path), "--no-bandit", "--offline", "--no-color", "-o", str(tmp_path / "r")])
    out = capsys.readouterr().out
    assert "No security findings." in out and "Security (" not in out and "Code quality (" not in out
    assert "Style and best practices (1)" in out

    main(["analyze", str(tmp_path), "--no-bandit", "--offline", "--json", "-o", str(tmp_path / "r")])
    data = json.loads(capsys.readouterr().out)
    assert {f["category"] for f in data["findings"]} == {STYLE}
