"""
False positives found by auditing a real project (a Python assistant daemon), each next to the
case that must still be reported: a rule loosened to silence noise must not go blind.
"""
import os
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from agentes.common.secret_values import is_token_like, looks_fabricated, looks_like_prose  # noqa: E402
from agentes.defensive.config_manager import ConfigManager  # noqa: E402


def _secrets(tmp_path, content, name="mod.py"):
    path = tmp_path / name
    path.write_text(content, encoding="utf-8")
    return ConfigManager.scan_file_for_secrets(str(path))


def _sast(tmp_path, code):
    from agentes.quality.static_checker import StaticCodeAnalyzer
    src = tmp_path / "mod.py"
    src.write_text(code, encoding="utf-8")
    return StaticCodeAnalyzer.analyze_python_file(str(src), prefer_bandit=False)


# --- Shared value heuristics -----------------------------------------------------------------

@pytest.mark.parametrize("value", [
    "Home Assistant (hogar inteligente)",
    "unicode61 remove_diacritics 2",
    "OpenAI Whisper (voice transcription) / GPT-4 Vision",
])
def test_descriptions_and_settings_are_prose(value):
    assert looks_like_prose(value, "HASS_TOKEN")


@pytest.mark.parametrize("value, name", [
    ("Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", "token"),   # a credential with a space
    ("ghp16C7e42F292c6912E7710c838347Ae178B4a", "token"),        # one unbroken string
    ("correct horse battery staple", "passphrase"),             # passphrases have spaces
    ("my super secret words", "DB_PASSWORD"),
])
def test_credentials_are_not_prose(value, name):
    assert not looks_like_prose(value, name)


def test_token_like_words_mix_letters_and_digits():
    assert is_token_like("dXNlcjpwYXNzd29yZDEyMw")
    assert not is_token_like("remove_diacritics")   # long, but only letters
    assert not is_token_like("abc123")               # too short


@pytest.mark.parametrize("text", ["sk-abc123DEF456ghi789JKL", "xxxxxxxxxxxxxxxx", "token-ABCDEFGHIJKLMNOP"])
def test_hand_typed_tokens_look_fabricated(text):
    assert looks_fabricated(text)


@pytest.mark.parametrize("text", [
    "sk-proj-" "Xq7Lm2Rv9TzK4pWc8NbH3sJd",   # split so the repo's own scan does not see a key
    "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc",
    "sk_live_" "51H0abcdef1234567890abcd",   # partly sequential: not enough to clear a live key
    "abc",                                 # too short to judge
])
def test_random_or_partial_tokens_do_not_look_fabricated(text):
    assert not looks_fabricated(text)


# --- Secret scan (per line) ------------------------------------------------------------------

def test_tokenize_is_not_a_token(tmp_path):
    assert _secrets(tmp_path, "    tokenize = 'unicode61 remove_diacritics 2'\n") == []
    assert _secrets(tmp_path, 'tokenizer = "bert-base-multilingual-cased"\n') == []
    assert _secrets(tmp_path, 'token = "dXNlcjpwYXNzd29yZDEyMw4f9a"\n')


def test_a_mapping_of_variables_to_descriptions_is_not_a_secret(tmp_path):
    code = ('optional_keys = {\n'
            '    "NEWS_API_KEY": "NewsAPI (noticias)",\n'
            '    "HASS_TOKEN": "Home Assistant (hogar inteligente)",\n'
            '}\n')
    assert _secrets(tmp_path, code) == []
    assert not [m for _, _, m in _sast(tmp_path, code) if "secret" in m.lower()]


def test_a_real_value_in_the_same_mapping_is_still_a_secret(tmp_path):
    code = 'env = {"HASS_TOKEN": "eyJ0eXAiOiJKV1QiLCJhbGciOi8f3a"}\n'
    assert _secrets(tmp_path, code)
    assert [m for _, _, m in _sast(tmp_path, code) if "secret" in m.lower()]


@pytest.mark.parametrize("line", [
    'auth: "AuthManager"',
    '    auth_token: "core.auth.Token"',
    'secret: "Optional[SecretStore]"',
    'api_key: "ApiKey | None"',
])
def test_python_annotations_name_a_type(tmp_path, line):
    assert _secrets(tmp_path, line + "\n") == []


def test_annotation_syntax_does_not_hide_key_material(tmp_path):
    # In Python this parses as an annotation, but the string is no type.
    assert _secrets(tmp_path, 'auth_token: "abcdef1234567890abcdef1234"\n')
    # And in YAML the same shape is a plain setting.
    assert _secrets(tmp_path, 'auth: "AuthManagerSecret"\n', name="config.yml")


def test_docstrings_are_documentation(tmp_path):
    code = ('class Registry:\n'
            '    """\n'
            '    Usage:\n'
            '        registry.add_user(user_id=123, auth_hash="bcrypt_hash")\n'
            '    """\n')
    assert _secrets(tmp_path, code) == []


def test_assigned_multiline_strings_are_still_scanned(tmp_path):
    code = 'CONFIG = """\npassword: "Zq8vLr2mXw4kTp9s"\n"""\n'
    assert _secrets(tmp_path, code)


def test_provider_keys_count_even_in_docstrings(tmp_path):
    code = 'def f():\n    """Use sk_live_' + '4eC39HqLyjWDarjtT1zdp7dc here."""\n'
    assert _secrets(tmp_path, code)


def test_line_numbers_survive_form_feeds(tmp_path):
    # str.splitlines() would also split on the form feed and shift the line number.
    hits = _secrets(tmp_path, 'x = 1\f\ntoken = "dXNlcjpwYXNzd29yZDEyMw4f9a"\n')
    assert [h[0] for h in hits] == [2]


def test_hand_typed_keys_in_tests_are_not_leaks(tmp_path):
    code = 's = redact("using sk-abc123DEF456ghi789JKL here")\n'
    assert _secrets(tmp_path, code, name="test_log_safety.py") == []
    # The same key outside a test file is reported.
    assert _secrets(tmp_path, code, name="log_safety.py")


def test_real_looking_keys_in_tests_are_still_leaks(tmp_path):
    code = 'KEY = "sk_live_' + '4eC39HqLyjWDarjtT1zdp7dc"\n'
    assert _secrets(tmp_path, code, name="test_billing.py")


# --- SQL built with an f-string --------------------------------------------------------------

def _sql_levels(tmp_path, code):
    return [(level, msg) for _, level, msg in _sast(tmp_path, code) if "SQL injection" in msg]


@pytest.mark.parametrize("call", [
    'conn.execute(f"PRAGMA table_info({_quote_ident(table)})")',
    'conn.execute(f"SELECT * FROM {quote_ident(t)} LIMIT {int(n)}")',
    'conn.execute(f"SELECT * FROM t LIMIT {len(rows)} OFFSET {10}")',
])
def test_fstrings_that_splice_only_safe_pieces_are_fine(tmp_path, call):
    assert _sql_levels(tmp_path, call + "\n") == []


def test_fstring_with_bound_values_is_medium(tmp_path):
    code = ('def update(con, row_id, **fields):\n'
            '    sets = ", ".join(f"{k} = ?" for k in fields)\n'
            '    con.execute(f"UPDATE t SET {sets} WHERE id = ?", (*fields.values(), row_id))\n')
    levels = _sql_levels(tmp_path, code)
    assert [lvl for lvl, _ in levels] == ["MEDIUM"]
    assert "spliced names do not come from user input" in levels[0][1]


@pytest.mark.parametrize("call", [
    'cur.execute(f"SELECT * FROM users WHERE name = \'{name}\'")',
    'cur.execute(f"SELECT * FROM users WHERE name = \'{name}\'", ())',     # nothing is bound
    'cur.execute(f"SELECT * FROM {table}", None)',
])
def test_fstring_with_values_in_the_text_is_still_high(tmp_path, call):
    assert [lvl for lvl, _ in _sql_levels(tmp_path, call + "\n")] == ["HIGH"]


def test_keyword_parameters_count_as_bound(tmp_path):
    code = 'cur.execute(f"SELECT {cols} FROM t WHERE id = %(id)s", params={"id": 1})\n'
    assert [lvl for lvl, _ in _sql_levels(tmp_path, code)] == ["MEDIUM"]


# --- Blocking I/O in coroutines --------------------------------------------------------------

def _perf(tmp_path, code):
    from agentes.refactor.code_metrics import CodeMetricsCalculator
    src = tmp_path / "perf.py"
    src.write_text(code, encoding="utf-8")
    return CodeMetricsCalculator.audit_performance(str(src))


def test_open_in_a_coroutine_is_low_impact(tmp_path):
    code = ('import time\n'
            'async def send(bot, path):\n'
            '    with open(path, "rb") as f:\n'
            '        await bot.send(f)\n'
            '    time.sleep(1)\n')
    found = {(cat, level) for _, cat, level, _ in _perf(tmp_path, code)}
    assert ("LOW IMPACT - BLOCKING I/O", "LOW") in found
    assert ("HIGH IMPACT - BLOCKING I/O", "HIGH") in found   # time.sleep still blocks


def test_the_pipeline_keeps_low_performance_findings_low(tmp_path):
    from agentes.common.orchestrator import run_pipeline
    (tmp_path / "app.py").write_text(
        'async def send(bot, path):\n    """Send a file."""\n'
        '    with open(path, "rb") as f:\n        await bot.send(f)\n', encoding="utf-8")
    report, _ = run_pipeline(str(tmp_path), output_dir=str(tmp_path / "reports"),
                             prefer_bandit=False, check_vulnerabilities=False)
    perf = [f for f in report["findings"] if f["rule_id"] == "PERF" and "open()" in f["message"]]
    assert [f["level"] for f in perf] == ["LOW"]


# --- systemd -------------------------------------------------------------------------------------

def test_the_real_unit_that_triggered_the_report_is_clean(tmp_path):
    from agentes.hardening.service_hardening import ServiceHardening
    unit = tmp_path / "assistant@.service"
    unit.write_text(
        "[Service]\nUser=%i\nNoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=read-only\n"
        "ReadWritePaths=/home/%i/app/memory_vault /home/%i/app/logs\nPrivateTmp=yes\n",
        encoding="utf-8")
    assert ServiceHardening.audit_systemd_service(str(unit))[0][1] == "OK"
