"""
Security boundary tests across the agents: embedded specs in HTML, symlinks in analysed
trees, cryptographic parameter bounds, outbound URL schemes, static evaluation budgets,
the SRE exporter, comment tokenization, template parameters and log redaction.

An auditing tool routinely reads untrusted repositories, so every boundary is exercised from
the hostile-input side: a `<script>` breakout in a docstring, a symlink pointing outside the
checkout, a tampered PBKDF2 record or an `# agentes: ignore` hidden inside a string literal.
"""
from __future__ import annotations

import ast
import base64
import hashlib
import io
import json
import os
import re
import sys
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from agentes import cli as agentes_cli  # noqa: E402
from agentes.common import network, orchestrator  # noqa: E402
from agentes.common.findings import Finding  # noqa: E402
from agentes.common.suppressions import InlineSuppressions, markers  # noqa: E402
from agentes.defensive import auth_manager, password_policy  # noqa: E402
from agentes.defensive.auth_manager import AuthManager, RateLimiter  # noqa: E402
from agentes.defensive.input_sanitizer import InputSanitizer  # noqa: E402
from agentes.devops.docker_compose_generator import DockerComposeGenerator  # noqa: E402
from agentes.devops.github_actions_generator import GitHubActionsGenerator  # noqa: E402
from agentes.devops.helm_generator import HelmGenerator  # noqa: E402
from agentes.docs.swagger_ui_generator import _INIT_SCRIPT, SwaggerUIGenerator  # noqa: E402
from agentes.hardening.k8s_hardening import K8sHardening  # noqa: E402
from agentes.hardening.webserver_hardening import WebServerHardening  # noqa: E402
from agentes.qa.api_contract_testing import APIContractTester  # noqa: E402
from agentes.qa.expected_values import _scrubbed_record_env, static_outcome  # noqa: E402
from agentes.quality import package_index, static_checker  # noqa: E402
from agentes.sre.health_checker import SystemHealthChecker  # noqa: E402
from agentes.sre.log_anomaly_auditor import LogAnomalyAuditor  # noqa: E402
from agentes.sre.prometheus_exporter import PrometheusExporter  # noqa: E402
from agentes.sre.structured_logger import StructuredLogger  # noqa: E402

# --- Swagger UI: JSON escaping, Subresource Integrity and CSP -------------------------------

def test_swagger_ui_escapes_script_breakout_and_includes_sri_and_csp(tmp_path):
    out = tmp_path / "swagger.html"
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "</script><script>alert(1)</script> & {braces}\u2028\u2029"},
        "paths": {},
    }
    SwaggerUIGenerator.generate_swagger_ui_html(spec, str(out))
    html = out.read_text(encoding="utf-8")

    assert "</script><script>alert(1)</script>" not in html
    assert "\\u003c/script\\u003e\\u003cscript\\u003ealert(1)\\u003c/script\\u003e" in html
    assert "\\u0026 {braces}\\u2028\\u2029" in html
    assert html.count('integrity="sha384-') == 3
    assert html.count('crossorigin="anonymous"') == 3
    assert "swagger-ui/5.18.2/" in html

    expected_hash = base64.b64encode(hashlib.sha256(_INIT_SCRIPT.encode("utf-8")).digest()).decode("ascii")
    assert f"script-src 'sha256-{expected_hash}' https://cdnjs.cloudflare.com;" in html
    assert "script-src 'unsafe-inline'" not in html
    assert "object-src 'none'" in html


# --- Symlinks pointing outside the analysed root --------------------------------------------

def test_symlink_escape_is_blocked_and_reported_without_reading_target(tmp_path, capsys):
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    outside_secret = outside_dir / "host_env"
    outside_secret.write_text("DATABASE_URL=secret_value_never_read\n", encoding="utf-8")
    outside_sub = outside_dir / "subdir"
    outside_sub.mkdir()
    (outside_sub / "leak.py").write_text("eval(x)\n", encoding="utf-8")

    repo = tmp_path / "repo"
    repo.mkdir()
    real_py = repo / "app.py"
    real_py.write_text('"""Module."""\n\n\ndef ok():\n    """Doc."""\n    return 1\n', encoding="utf-8")
    # Projects legitimately use symlinks pointing to other files in the same checkout, so an
    # in-tree link is kept; anything resolving outside the root must never be opened and must
    # never have its resolved host path echoed in the report.
    (repo / "internal_link.py").symlink_to(real_py)
    (repo / "escape.env").symlink_to(outside_secret)
    (repo / "escape.py").symlink_to(outside_sub / "leak.py")
    (repo / "escape_dir").symlink_to(outside_sub)
    (repo / "escape.log").symlink_to(outside_secret)
    (repo / "requirements.txt").symlink_to(outside_secret)

    assert not orchestrator.is_escaped_symlink(str(repo / "internal_link.py"), str(repo))
    assert orchestrator.is_escaped_symlink(str(repo / "escape.env"), str(repo))
    assert orchestrator.scan_escaped_symlinks(str(real_py)) == []

    report, code = orchestrator.run_pipeline(
        str(repo), output_dir=str(tmp_path / "reports"), prefer_bandit=False, check_vulnerabilities=False,
    )
    assert code == 1
    symlink_findings = [f for f in report["findings"] if f["rule_id"] == "SYMLINK"]
    assert len(symlink_findings) == 5
    for item in symlink_findings:
        assert item["level"] == "HIGH"
        assert item["category"] == "security"
        assert "outside" not in item["message"] or "host_env" not in item["message"]
        assert "secret_value_never_read" not in item["message"]
    # Neither the external secret file nor the external Python file was opened by any stage.
    assert not any("secret_value_never_read" in f["message"] for f in report["findings"])
    assert not any("eval()" in f["message"] for f in report["findings"])

    # The standalone secrets and audit commands share the same directory-escape check.
    assert agentes_cli.main(["secrets", str(repo), "--json"]) == 1
    sec_data = json.loads(capsys.readouterr().out)
    assert any(f["rule_id"] == "SYMLINK" for f in sec_data["findings"])

    assert agentes_cli.main(["audit", str(repo), "--json"]) == 1
    aud_data = json.loads(capsys.readouterr().out)
    assert any(f["rule_id"] == "SYMLINK" for f in aud_data["findings"])


# --- Password bounds, bcrypt pre-hashing and PBKDF2 parameters ------------------------------

def test_password_max_bytes_and_bcrypt_long_password_support(monkeypatch, capsys):
    oversized = "A" * 1025
    score, feedback = AuthManager.evaluate_password_strength(oversized)
    assert score == 0 and "1024" in feedback[0]
    with pytest.raises(ValueError, match="1024"):
        AuthManager.hash_password(oversized)
    with pytest.raises(ValueError, match="iterations"):
        AuthManager.hash_password("ValidPass-123!", iterations=9_999_999)
    with pytest.raises(ValueError, match="iterations"):
        AuthManager.hash_password("ValidPass-123!", iterations=True)
    assert AuthManager.verify_password(oversized, "pbkdf2:sha256:1000:c2Fs:aGFzaA==") is False
    assert password_policy.pwned_count(oversized) is None

    # The CLI refuses oversized passwords before hashing or querying Have I Been Pwned.
    monkeypatch.setattr(sys, "stdin", io.StringIO(oversized + "\n"))
    assert agentes_cli.main(["password", "check", "--stdin"]) == 2
    assert "1024-byte" in capsys.readouterr().err

    # bcrypt 5.x rejects raw inputs longer than 72 bytes, so longer passwords are pre-hashed
    # with SHA-256 under their own prefix while hashes of <=72 bytes keep the plain bcrypt format.
    pytest.importorskip("bcrypt")
    monkeypatch.setattr(auth_manager, "HAS_ARGON2", False)
    monkeypatch.setattr(auth_manager, "HAS_BCRYPT", True)
    short_pw = "Short-Bcrypt-Pass-123!"
    short_hash = AuthManager.hash_password(short_pw)
    assert short_hash.startswith("bcrypt:")
    assert AuthManager.verify_password(short_pw, short_hash)
    assert not AuthManager.verify_password("X" * 80, short_hash)

    long_pw = "Long-Bcrypt-Passphrase-" + ("Z" * 80)
    long_hash = AuthManager.hash_password(long_pw)
    assert long_hash.startswith("bcrypt-sha256:")
    assert AuthManager.verify_password(long_pw, long_hash)
    assert not AuthManager.verify_password(long_pw + "!", long_hash)
    assert not AuthManager.needs_rehash(long_hash)

    # A hash stored for an optional backend that is not installed fails verification cleanly.
    monkeypatch.setattr(auth_manager, "HAS_BCRYPT", False)
    assert AuthManager.verify_password(short_pw, short_hash) is False
    assert AuthManager.verify_password(long_pw, long_hash) is False
    assert AuthManager.verify_password(short_pw, "argon2:$argon2id$v=19$m=65536,t=3,p=4$abc$def") is False


def test_verify_password_rejects_tampered_pbkdf2_parameters():
    salt_b64 = base64.b64encode(os.urandom(16)).decode("ascii")
    digest_b64 = base64.b64encode(hashlib.pbkdf2_hmac("sha256", b"pw", b"salt", 1000)).decode("ascii")
    bad_hashes = [
        f"other:sha256:1000:{salt_b64}:{digest_b64}",
        f"pbkdf2:md5:1000:{salt_b64}:{digest_b64}",
        f"pbkdf2:sha1:1000:{salt_b64}:{digest_b64}",
        f"pbkdf2:sha256:0:{salt_b64}:{digest_b64}",
        f"pbkdf2:sha256:9999999:{salt_b64}:{digest_b64}",
        f"pbkdf2:sha256:1000::{digest_b64}",
        f"pbkdf2:sha256:1000:{salt_b64}:c2hvcnQ=",
    ]
    for stored in bad_hashes:
        assert AuthManager.verify_password("pw", stored) is False, stored


def test_tokens_and_csrf_reject_empty_keys_and_rate_limiter_is_thread_safe():
    with pytest.raises(ValueError, match="non-empty"):
        AuthManager.create_secure_token({"sub": "a"}, "")
    with pytest.raises(ValueError, match="non-empty"):
        AuthManager.create_csrf_token("", "sess")
    assert AuthManager.verify_secure_token("a.b.c", "") == (False, None, "Invalid secret key")
    assert AuthManager.verify_secure_token(123, "key") == (False, None, "Invalid token format")  # type: ignore[arg-type]
    assert AuthManager.verify_csrf_token("s:1:a", "", "s") is False
    assert AuthManager.verify_csrf_token("s:1:a", "k", None) is False  # type: ignore[arg-type]

    limiter = RateLimiter(max_requests=20, window_seconds=60, max_tracked_keys=50)
    results = []
    lock = threading.Lock()

    def worker(idx: int) -> None:
        ok = limiter.is_allowed(f"client-{idx % 3}")
        with lock:
            results.append(ok)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(90)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    # Three identifiers share 90 concurrent attempts; each identifier's window admits at most 20.
    assert sum(results) == 60


# --- Outbound HTTP schemes, redirects and response size limits ------------------------------

def test_safe_http_rejects_non_http_schemes_redirects_and_oversized_bodies(capsys):
    for bad_url in ("file:///etc/passwd", "ftp://example.com/a", "http://", 123):
        with pytest.raises(ValueError, match="Unsupported or invalid URL"):
            network.validate_http_url(bad_url)  # type: ignore[arg-type]

    contract = APIContractTester.request_and_validate("file:///etc/passwd")
    assert not contract["passed"] and "only http:// and https://" in contract["error"]

    probe = SystemHealthChecker.check_http("file:///etc/passwd")
    assert not probe["ok"] and probe["status_code"] is None

    with pytest.raises(package_index.IndexUnavailable):
        package_index.http_get_json("file:///etc/passwd")

    assert agentes_cli.main(["health", "--http", "ftp://example.com"]) == 2
    assert "http:// or https://" in capsys.readouterr().err

    # Reading stops at max_bytes + 1 so an oversized body cannot exhaust memory.
    assert network.read_bounded(io.BytesIO(b"abc"), max_bytes=3) == b"abc"
    with pytest.raises(network.ResponseTooLargeError):
        network.read_bounded(io.BytesIO(b"abcd"), max_bytes=3)

    # urllib's built-in HTTPRedirectHandler rejects file:// itself, but still follows 302
    # redirects to ftp://; _SafeRedirectHandler must intercept those before connecting.
    class _RedirectToFtp(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", "ftp://example.com/file")
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), _RedirectToFtp)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}/redirect"
        with pytest.raises(ValueError, match="only http:// and https://"):
            network.safe_urlopen(url, timeout=3)
    finally:
        server.shutdown()
        server.server_close()


# --- Static AST evaluation budget and recorder environment ----------------------------------

def test_static_ast_evaluator_caps_sequence_multiplication_and_scrubs_record_env(monkeypatch):
    src = (
        "def huge_str(n):\n    return 'A' * n\n"
        "def huge_rev(n):\n    return n * [0]\n"
        "def huge_int(n):\n    return (1 << 50) * (1 << 50) * n\n"
    )
    tree = ast.parse(src)
    fn_str, fn_rev, fn_int = tree.body
    assert static_outcome(fn_str, ["n"], ["1000000"]) is None
    assert static_outcome(fn_rev, ["n"], ["1000000"]) is None
    assert static_outcome(fn_str, ["n"], ["3"]) == ("value", "'AAA'", "")

    # Repeated squaring crosses the integer bit budget and gives up rather than allocating.
    big_src = "def huge_bits():\n    x = 1 << 64\n    y = x * x\n    z = y * y\n    w = z * z\n    v = w * w\n    u = v * v\n    t = u * u\n    return t * t\n"
    big_fn = ast.parse(big_src).body[0]
    assert static_outcome(big_fn, [], []) is None

    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "dummy-ci-value")
    monkeypatch.setenv("GITHUB_TOKEN", "dummy-ci-value")
    env = _scrubbed_record_env()
    assert "AWS_SECRET_ACCESS_KEY" not in env
    assert "GITHUB_TOKEN" not in env
    assert env["AGENTES_OFFLINE"] == "1"


# --- Prometheus exporter: routing, headers and concurrency ----------------------------------

def test_prometheus_exporter_exact_routes_headers_and_concurrency_cap():
    entered = threading.Event()
    release = threading.Event()

    def slow_health():
        entered.set()
        release.wait(timeout=3)
        return {"status": "HEALTHY", "python_version": "3.x", "checks": []}

    PrometheusExporter.reset()
    handler = PrometheusExporter.build_handler(slow_health, max_concurrent=1, request_timeout=3.0)
    assert handler.timeout == 3.0
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        # Only the exact path /metrics is served; prefix collisions such as /metrics_extra 404.
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(f"{base}/metrics_extra", timeout=3)
        assert exc_info.value.code == 404
        assert exc_info.value.headers["X-Content-Type-Options"] == "nosniff"
        assert exc_info.value.headers["Cache-Control"] == "no-store"

        # Two Event gates hold the single concurrency slot deterministically (without sleep) so
        # a second request arriving mid-flight is guaranteed to receive HTTP 503.
        first_result = {}

        def first_call():
            with urllib.request.urlopen(f"{base}/healthz", timeout=5) as resp:
                first_result["status"] = resp.status
                first_result["body"] = json.loads(resp.read().decode())

        t1 = threading.Thread(target=first_call)
        t1.start()
        assert entered.wait(timeout=3)
        try:
            with pytest.raises(urllib.error.HTTPError) as busy_exc:
                urllib.request.urlopen(f"{base}/metrics", timeout=3)
            assert busy_exc.value.code == 503
        finally:
            release.set()
            t1.join(timeout=3)
        assert first_result["status"] == 200 and first_result["body"]["python_version"] == "3.x"
    finally:
        server.shutdown()
        server.server_close()
        PrometheusExporter.reset()


# --- Inline suppressions in string literals and Bandit option separator ---------------------

def test_inline_suppressions_ignore_markers_inside_string_literals_and_bandit_uses_double_dash(tmp_path, monkeypatch):
    assert markers('eval(x + " # agentes: ignore")') == set()
    assert markers("eval(x + ' # nosec B307')") == set()
    assert markers('x = "val"  # agentes: ignore[SECRET]', is_python=False) == {"secret"}
    assert markers('x = "val # agentes: ignore[SECRET]"', is_python=False) == set()
    assert markers(r'x = "esc\" # agentes: ignore"', is_python=False) == set()

    py_file = tmp_path / "sneaky.py"
    py_file.write_text(
        '"""\n# agentes: ignore\n"""\n'
        'msg = "hello # agentes: ignore"\n'
        'x = eval("1 # nosec")\n',
        encoding="utf-8",
    )
    inline = InlineSuppressions()
    f_multiline = Finding(str(py_file), 2, "HIGH", "msg", "SECRET")
    f_string = Finding(str(py_file), 5, "CRITICAL", "eval()", "SAST-CRITICAL")
    assert inline.filter([f_multiline, f_string]) == [f_multiline, f_string]

    cfg_file = tmp_path / "app.env"
    cfg_file.write_text('KEY="val # agentes: ignore"\nOTHER=1  # agentes: ignore[ENV]\n', encoding="utf-8")
    f_cfg_lit = Finding(str(cfg_file), 1, "HIGH", "msg", "ENV")
    f_cfg_real = Finding(str(cfg_file), 2, "HIGH", "msg", "ENV")
    assert InlineSuppressions().filter([f_cfg_lit, f_cfg_real]) == [f_cfg_lit]

    seen_cmds = []

    def fake_run(cmd, **kwargs):
        seen_cmds.append(cmd)
        return type("Proc", (), {"stdout": json.dumps({"results": []})})()

    monkeypatch.setattr(static_checker.subprocess, "run", fake_run)
    static_checker._run_bandit(["bandit"], [str(py_file)])
    assert seen_cmds and "--" in seen_cmds[0]
    assert seen_cmds[0][seen_cmds[0].index("--") + 1:] == [str(py_file)]


# --- Modules planted in the audited project --------------------------------------------------


def _plant_module(project, name):
    """A module that leaves a marker behind when Python imports or runs it. Returns the marker."""
    marker = project / f"{name}.executed"
    (project / f"{name}.py").write_text(f"open({str(marker)!r}, 'w').close()\n", encoding="utf-8")
    return marker


def test_bandit_does_not_run_a_bandit_module_of_the_audited_project(tmp_path, monkeypatch):
    """`python -m` puts the current directory first on sys.path. Does not need Bandit installed."""
    marker = _plant_module(tmp_path, "bandit")
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    static_checker._run_bandit([sys.executable, "-m", "bandit"], ["app.py"])
    assert not marker.exists()


def test_auditing_from_inside_a_project_ignores_its_modules_and_keeps_bandit_findings(tmp_path, monkeypatch):
    pytest.importorskip("bandit")
    markers_left = [_plant_module(tmp_path, name) for name in ("bandit", "yaml", "json")]
    (tmp_path / "app.py").write_text("import hashlib\n\nh = hashlib.md5(b'x')\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        static_checker.StaticCodeAnalyzer, "bandit_command",
        staticmethod(lambda: [sys.executable, "-m", "bandit"]),
    )
    # A relative path still reaches Bandit, and its findings come back under the path given.
    batch = static_checker.StaticCodeAnalyzer._analyze_batch_with_bandit(["app.py"])
    assert [marker.name for marker in markers_left if marker.exists()] == []
    assert batch is not None and list(batch) == ["app.py"]
    assert [line for line, _, _ in batch["app.py"]] == [3]


# --- Workflow action SHAs, template parameter checks and header values ----------------------

def test_github_actions_pinned_by_sha_and_generators_reject_injection(tmp_path, capsys):
    wf_out = tmp_path / "devsecops.yml"
    GitHubActionsGenerator.generate_workflow(str(wf_out))
    wf_text = wf_out.read_text(encoding="utf-8")
    for uses_line in re.findall(r"uses:\s+(\S+)", wf_text):
        assert re.search(r"@[0-9a-f]{40}$", uses_line), uses_line

    # Compose binds ports to loopback and drops all Linux capabilities by default.
    dc = tmp_path / "docker-compose.yml"
    DockerComposeGenerator.generate_compose_file(str(dc), service_name="api", port=8000)
    dc_text = dc.read_text(encoding="utf-8")
    assert '"127.0.0.1:8000:8000"' in dc_text
    assert "cap_drop:\n      - ALL" in dc_text

    # Template inputs containing newlines, quotes or directive delimiters are rejected before
    # rendering so callers cannot inject extra Nginx, Caddy, Compose or Kubernetes directives.
    with pytest.raises(ValueError, match="domain"):
        WebServerHardening.generate_nginx_config("example.com;\nlocation /evil {}")
    with pytest.raises(ValueError, match="csp_policy"):
        WebServerHardening.generate_caddy_config("example.com", 'default-src "self"')
    with pytest.raises(ValueError, match="service_name"):
        DockerComposeGenerator.generate_compose_file(str(dc), service_name="api\n  privileged: true")
    with pytest.raises(ValueError, match="port"):
        DockerComposeGenerator.generate_compose_file(str(dc), port=70000)
    with pytest.raises(ValueError, match="chart_name"):
        HelmGenerator.generate_helm_chart(str(tmp_path / "c"), chart_name="bad\nname")
    with pytest.raises(ValueError, match="image_repo"):
        HelmGenerator.generate_helm_chart(str(tmp_path / "c"), image_repo="img\nkey: val")
    with pytest.raises(ValueError, match="port"):
        HelmGenerator.generate_helm_chart(str(tmp_path / "c"), port=0)
    with pytest.raises(ValueError, match="pod name"):
        K8sHardening.generate_hardened_pod_manifest(name="bad name")
    with pytest.raises(ValueError, match="container image"):
        K8sHardening.generate_hardened_pod_manifest(image="nginx\nprivileged: true")

    # On the CLI, generator ValueErrors become usage errors (exit code 2) without a traceback.
    assert agentes_cli.main(["generate", "nginx", "--domain", "bad;host", "-o", str(tmp_path / "n.conf")]) == 2
    assert "Invalid domain" in capsys.readouterr().err

    # Present headers with weak directives are flagged, while DEFAULT_HTTP_HEADERS stays clean.
    assert WebServerHardening.audit_http_headers(WebServerHardening.DEFAULT_HTTP_HEADERS)[0][1] == "OK"
    weak_headers = {
        "Content-Security-Policy": "default-src * 'unsafe-inline'",
        "X-Frame-Options": "ALLOW-FROM https://evil.example",
        "X-Content-Type-Options": "sniff",
        "Strict-Transport-Security": "max-age=0",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "geolocation=()",
    }
    weak_findings = WebServerHardening.audit_http_headers(weak_headers)
    flagged = {h for h, lvl, _ in weak_findings if lvl == "MEDIUM"}
    assert flagged == {
        "Content-Security-Policy",
        "X-Frame-Options",
        "X-Content-Type-Options",
        "Strict-Transport-Security",
    }


# --- Structured log masking, log snippet redaction and filename sanitisation ----------------

def test_log_redaction_cycle_guard_and_input_sanitizer_hardening(tmp_path):
    logger = StructuredLogger("svc")
    cyclic: dict = {"db_password": "v1", "access_token": "v2", "cookie": "v3", "safe": "ok"}
    cyclic["self"] = cyclic
    entry = json.loads(logger.info("event", context=cyclic))
    ctx = entry["context"]
    assert ctx["db_password"] == "***MASKED***"
    assert ctx["access_token"] == "***MASKED***"
    assert ctx["cookie"] == "***MASKED***"
    assert ctx["safe"] == "ok"
    assert ctx["self"] == "[CIRCULAR]"

    # Sample credentials are built by concatenation so the repository's own secret scanner does
    # not treat this test fixture as a leaked credential on disk.
    log_file = tmp_path / "app.log"
    fake_url = "postgresql" + "://admin:" + "SuperSecret99" + "@db.internal/app"
    fake_hdr = "Authorization: Bearer " + "AbCdEf1234567890XyZ"
    log_file.write_text(
        f"ConnectionRefusedError reaching {fake_url}\n"
        f"Authentication failed {fake_hdr} api_key=RawVal987654\n",
        encoding="utf-8",
    )
    anomalies = LogAnomalyAuditor.audit_log_file(str(log_file))
    assert len(anomalies) == 2
    assert "SuperSecret99" not in anomalies[0][3] and "***REDACTED***" in anomalies[0][3]
    assert "AbCdEf1234567890XyZ" not in anomalies[1][3] and "RawVal987654" not in anomalies[1][3]

    assert InputSanitizer.sanitize_filename(r"..\..\etc\passwd") == "passwd"
    assert InputSanitizer.sanitize_filename(".env") == "env"
    assert InputSanitizer.sanitize_filename(".") == "file_default"
    assert len(InputSanitizer.sanitize_filename("a" * 300)) == 255
    assert InputSanitizer.validate_string_whitelist("a]b", r"a-z\]") is True
    with pytest.raises(ValueError, match="unescaped"):
        InputSanitizer.validate_string_whitelist("abc", r"a-z]")
