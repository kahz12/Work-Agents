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
    "OpenAI Whisper (voice transcription) / GPT-4 Vision",
    "Token from the admin panel",                  # a whole sentence, even without punctuation
    "dev key, do not use",                         # punctuation inside the text
    "Long-lived token.",                           # a capitalised sentence...
    "Token for the admin panel:",                  # ...or label, however short
    "Is this the token?",
])
def test_descriptions_are_prose(value):
    assert looks_like_prose(value, "HASS_TOKEN")


@pytest.mark.parametrize("value, name", [
    ("Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", "token"),   # a credential with a space
    ("Basic dXNlcjpwYXNz", "auth_header"),                      # short, but an auth scheme
    ("ghp16C7e42F292c6912E7710c838347Ae178B4a", "token"),        # one unbroken string
    ("correct horse battery staple", "passphrase"),             # passphrases have spaces
    ("my super secret words", "DB_PASSWORD"),
    ("super secret key", "secret_key"),                         # a few plain words: a weak key
    ("this is my secret", "SECRET_KEY"),
    ("open sesame!", "secret_key"),                             # a final mark alone is no sentence
    ("super secret key.", "SECRET_KEY"),
])
def test_credentials_are_not_prose(value, name):
    assert not looks_like_prose(value, name)


@pytest.mark.parametrize("name", ["PASSPORT_TOKEN", "BYPASS_TOKEN", "COMPASS_API_KEY", "passportToken"])
def test_names_that_only_contain_pass_are_not_password_names(name):
    assert looks_like_prose("Passport (identity provider)", name)


@pytest.mark.parametrize("name", ["DB_PASS", "smtpPass", "db-pass", "XMLPass", "userPassword"])
def test_pass_as_a_word_still_names_a_password(name):
    assert not looks_like_prose("Passport (identity provider)", name)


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


@pytest.mark.parametrize("code", [
    'app.secret_key = "super secret key"\n',
    'SECRET_KEY = "this is my secret"\n',
    'connect(api_key="open sesame now")\n',
    'x = {"client_secret": "red green blue"}\n',
    'SECRET_KEY = "open sesame!"\n',
    'connect(api_key="super secret key.")\n',
])
def test_weak_secrets_of_a_few_words_are_still_secrets(tmp_path, code):
    assert _secrets(tmp_path, code)
    assert [m for _, _, m in _sast(tmp_path, code) if "secret" in m.lower()]


@pytest.mark.parametrize("code", [
    'HELP = {"HASS_TOKEN": "Long-lived token."}\n',
    'HELP = {"api_key": "Key for the maps API:"}\n',
])
def test_a_short_capitalised_label_is_still_a_description(tmp_path, code):
    # The pair of the weak passphrases above: same length, but written as a sentence or label.
    assert _secrets(tmp_path, code) == []
    assert not [m for _, _, m in _sast(tmp_path, code) if "secret" in m.lower()]


def test_an_auth_header_value_is_a_secret_despite_the_field_name(tmp_path):
    assert _secrets(tmp_path, '{"auth_header": "Basic dXNlcjpwYXNz"}\n', name="settings.json")
    assert _secrets(tmp_path, '{"auth_header": "bearer abcdefgh1234"}\n', name="settings.json")  # any case
    # A template that inserts the token at runtime is not.
    assert _secrets(tmp_path, 'h = {"auth_header": f"Bearer {token}"}\n') == []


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


@pytest.mark.parametrize("code", [
    'def f(auth: "AuthManager"):\n    pass\n',
    'def f(self, auth_token: "Token | None" = None):\n    pass\n',
    'def f(\n    self, auth: "AuthManager", token: "Optional[Token]",\n):\n    pass\n',
    'class A:\n    def __init__(self, a):\n        self.auth: "AuthManager" = a\n',
])
def test_parameter_and_attribute_annotations_name_a_type(tmp_path, code):
    assert _secrets(tmp_path, code) == []


def test_a_parameter_annotation_does_not_hide_key_material(tmp_path):
    assert _secrets(tmp_path, 'def f(auth_token: "abcdef1234567890abcdef1234"):\n    pass\n')


def test_an_annotation_does_not_clear_the_same_name_elsewhere_on_the_line(tmp_path):
    # An annotation is told by where its string starts, not by the name it annotates.
    code = 'def f(token: "Token", d={"token": "Hunter2Hunter2"}):\n    pass\n'
    assert [h[0] for h in _secrets(tmp_path, code)] == [1]


def test_annotation_columns_count_characters_not_bytes(tmp_path):
    # The parser gives columns in UTF-8 bytes, and 'ñ' takes two of them.
    assert _secrets(tmp_path, 'def f(año: int, auth: "AuthManager"):\n    pass\n') == []


def test_a_file_that_does_not_parse_is_still_scanned(tmp_path):
    # Python 2 syntax: the parser finds no annotations, so a parameter annotation after code on
    # its line is read as a setting (the price of the fallback), and real secrets are found.
    code = 'def f(auth: "AuthManager"):\n    pass\nprint "x"\ntoken = "dXNlcjpwYXNzd29yZDEyMw4f9a"\n'
    assert [h[0] for h in _secrets(tmp_path, code)] == [1, 4]


@pytest.mark.parametrize("value", ["Dict[str, List[Token]]", "Optional[Dict[str, Token]] | None"])
def test_nested_and_joined_types_are_annotations(tmp_path, value):
    assert _secrets(tmp_path, f'secret: "{value}"\n') == []


@pytest.mark.parametrize("value", [
    "TokenType]",          # closes a bracket it never opened
    "|TokenType",          # an empty alternative
    "TokenType(x)",        # a call, not a subscript
    "List[Token]Extra",    # text after the subscript
])
def test_malformed_types_are_not_annotations(tmp_path, value):
    assert _secrets(tmp_path, f'secret: "{value}"\n')


def test_a_hostile_annotation_line_does_not_hang_the_scan(tmp_path):
    # A regex that allowed ']' and '|' in brackets and repeated on '|' backtracked
    # exponentially: 24 repetitions took 2 s and every one more doubled it.
    import time
    line = 'token: "A[' + "a]|A[" * 2000 + '!"\n'
    start = time.perf_counter()
    _secrets(tmp_path, line)
    assert time.perf_counter() - start < 1


def test_a_cleared_value_does_not_hide_a_secret_later_on_the_line(tmp_path):
    line = '{"auth_token_help": "Token from the admin panel", "auth_token": "Zq8vLr2mXw4kTp9sQ1x"}\n'
    assert [h[0] for h in _secrets(tmp_path, line, name="settings.json")] == [1]
    # In a test file, a hand-typed key first on the line must not hide a real one after it.
    code = 'assert redact("sk-abc123DEF456ghi789JKL") != "sk-proj-' + 'Xq7Lm2Rv9TzK4pWc8NbH3sJd"\n'
    assert _secrets(tmp_path, code, name="test_redact.py")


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


@pytest.mark.parametrize("opening", ['"""', 'f"""'])
def test_settings_inside_a_string_are_not_annotations(tmp_path, opening):
    # Embedded YAML is data: 'password: "Hunter2Hunter2"' there is a setting, even though the
    # value reads like a type name and would be one in a line of Python code.
    code = (f'DEFAULT = {opening}\ndatabase:\n  password: "Hunter2Hunter2"\n'
            '  api_key: "abcdefABCDEFghijkl"\n"""\n')
    assert [h[0] for h in _secrets(tmp_path, code)] == [3, 4]


@pytest.mark.skipif(sys.version_info < (3, 12), reason="an f-string inside one with the same quotes")
def test_settings_inside_a_nested_fstring_are_not_annotations(tmp_path):
    code = 'X = f"""\n{f"""\npassword: "Hunter2Hunter2"\n"""}\n"""\n'
    assert [h[0] for h in _secrets(tmp_path, code)] == [3]


def test_docstrings_are_documentation_in_files_with_a_byte_order_mark(tmp_path):
    # A leading BOM used to stop the tokenizer, and every docstring was scanned as code.
    path = tmp_path / "mod.py"
    path.write_bytes(b'\xef\xbb\xbf"""\nUsage: add_user(auth_hash="bcrypt_hash")\n"""\n')
    assert ConfigManager.scan_file_for_secrets(str(path)) == []


def test_big_files_are_read_one_line_at_a_time(tmp_path):
    import tracemalloc
    path = tmp_path / "dump.json"
    with open(path, "w", encoding="utf-8") as f:
        for i in range(20_000):
            f.write('{"id": %d, "name": "row %d with some padding text"}\n' % (i, i))
        f.write('{"api_key": "Zq8vLr2mXw4kTp9sQ1x"}\n')
    tracemalloc.start()
    try:
        hits = ConfigManager.scan_file_for_secrets(str(path))
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert [h[0] for h in hits] == [20_001]
    # 1.1 MB on disk: reading it whole peaks at about twice that, line by line at ~160 KB.
    assert peak < path.stat().st_size / 2


def test_python_too_big_to_parse_is_still_scanned(tmp_path, monkeypatch):
    monkeypatch.setattr(ConfigManager, "_MAX_PARSED_SOURCE_BYTES", 10)
    code = 'x = 1\f\ntoken = "dXNlcjpwYXNzd29yZDEyMw4f9a"\n'
    assert [h[0] for h in _secrets(tmp_path, code)] == [2]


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


# --- .env files, where values have no quotes -------------------------------------------------

@pytest.mark.parametrize("name, line", [
    (".env", "API_KEY=Zq8vLr2mXw4kTp9sQ1xAb"),
    (".env", "export DB_PASSWORD=Hunter2Hunter2"),
    (".env.production", "SECRET_KEY=Zq8vLr2mXw4kTp9sQ1x  # prod"),
    ("prod.env", "STRIPE_SECRET=Zq8vLr2mXw4kTp9sQ1x"),
    (".envrc", "export GH_TOKEN=Zq8vLr2mXw4kTp9sQ1x"),
])
def test_unquoted_values_in_env_files_are_secrets(tmp_path, name, line):
    [(number, _, masked)] = _secrets(tmp_path, line + "\n", name=name)
    assert number == 1 and "***REDACTED***" in masked and "Zq8vLr2mXw4kTp9sQ1x" not in masked


@pytest.mark.parametrize("name, line", [
    (".env.example", "API_KEY=your-api-key-here"),     # the usual placeholders
    (".env", "SECRET_KEY=changeme"),
    (".env", "API_KEY=${VAULT_API_KEY}"),
    (".env", "API_KEY="),
    (".env", "# API_KEY=Zq8vLr2mXw4kTp9sQ1xAb"),      # commented out
    (".env", "PASSWORD_MIN_LENGTH=12"),
    (".env", "API_KEY_NAME=x-api-key-header"),         # names a field
    ("run.sh", "API_KEY=Zq8vLr2mXw4kTp9sQ1xAb ./run"),  # outside .env files a bare value is not read
])
def test_env_lines_that_hold_no_secret(tmp_path, name, line):
    assert _secrets(tmp_path, line + "\n", name=name) == []


@pytest.mark.parametrize("line", [
    "TOKEN_URL=https://auth.acme.io/oauth/token",
    "SECRET_KEY_FILE=/run/secrets/secret_key",
    "PRIVATE_KEY_PATH=~/.ssh/id_ed25519",
])
def test_a_url_or_path_says_where_a_secret_is(tmp_path, line):
    assert _secrets(tmp_path, line + "\n", name=".env") == []
    key, _, value = line.partition("=")
    code = f'{key} = "{value}"\n'                       # quoted, and in Python code, alike
    assert _secrets(tmp_path, code) == []
    assert not [m for _, _, m in _sast(tmp_path, code) if "secret" in m.lower()]


@pytest.mark.parametrize("line", [
    "WEBHOOK_TOKEN=https://hooks.acme.io/T0001/Zq8vLr2mXw4kTp9sQ1xAb",   # key material in the path
    "CALLBACK_TOKEN=https://acme.io/cb?token=Zq8vLr2mXw4kTp9s",          # or in the query
    "DB_PASSWORD_URL=https://admin:Hunter2Hunter2@db.acme.io/app",       # or before the host
])
def test_a_url_that_carries_the_secret_is_still_one(tmp_path, line):
    assert _secrets(tmp_path, line + "\n", name=".env")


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


@pytest.mark.parametrize("call", [
    'cur.execute("SELECT * FROM " + quote_ident(t))',
    'cur.execute("SELECT * FROM t LIMIT %d" % int(n))',
    'cur.execute("SELECT * FROM t LIMIT %(n)s" % {"n": int(n)})',
    'cur.execute("SELECT * FROM {} LIMIT {}".format(quote_ident(t), len(rows)))',
    'cur.execute("SELECT * " + "FROM t")',
])
def test_every_syntax_that_splices_only_safe_pieces_is_fine(tmp_path, call):
    # Concatenation, % and .format are judged like an f-string: by what they splice.
    assert _sql_levels(tmp_path, call + "\n") == []


@pytest.mark.parametrize("call", [
    'cur.execute("SELECT * FROM " + quote_ident(t) + " LIMIT " + str(n))',   # str() of anything
    'cur.execute(TEMPLATE % int(n))',                                         # the text is not seen
    'cur.execute("SELECT * FROM {}".format(*names))',                         # nor what fills it
])
def test_a_piece_that_is_unsafe_or_unknown_is_still_high(tmp_path, call):
    assert [lvl for lvl, _ in _sql_levels(tmp_path, call + "\n")] == ["HIGH"]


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


@pytest.mark.parametrize("helper", [
    "unquote(q)",          # decodes %27 into a quote
    "html.unescape(q)",
    "re.escape(q)",        # does not escape the quote
    "shlex.quote(q)",
    "get_quote(q)",
    "quote_plus(q)",
    "urllib.parse.quote(q)",
    "markupsafe.escape(q)",
    "helpers[0](q)",       # a call whose name cannot be read
])
def test_helpers_that_do_not_quote_for_sql_are_not_safe(tmp_path, helper):
    call = f'cur.execute(f"SELECT * FROM users WHERE name = \'{{{helper}}}\'")\n'
    assert [lvl for lvl, _ in _sql_levels(tmp_path, call)] == ["HIGH"]


@pytest.mark.parametrize("call", [
    'conn.execute(f"SELECT * FROM {db.escape_identifier(t)}")',
    'cur.execute(f"SELECT * FROM t WHERE n = \'{conn.escape_string(q)}\'")',     # MySQLdb
])
def test_project_quoting_helpers_are_still_safe(tmp_path, call):
    assert _sql_levels(tmp_path, call + "\n") == []


@pytest.mark.parametrize("call", [
    'cur.execute(f"SELECT * FROM users WHERE name = \'{name}\' AND id = ?", (uid,))',
    'cur.execute(f"SELECT * FROM t WHERE a LIKE \'%{q}%\' AND id = ?", (i,))',
    'cur.execute("SELECT * FROM t WHERE n = \'" + name + "\' AND id = ?", (i,))',
    'cur.execute("SELECT * FROM t WHERE n = \'%s\' AND id = ?" % name, (i,))',
    'cur.execute("SELECT * FROM t WHERE n = \'{}\' AND id = ?".format(name), (i,))',
    'cur.execute(f"SELECT * FROM users WHERE name = \'{name}\'", params)',
    'cur.executemany(f"INSERT INTO t VALUES (\'{x}\', ?)", rows)',
    'cur.execute("SELECT * FROM t WHERE n = \'%(n)s\' AND id = ?" % {"n": name}, (i,))',
    # The escaped value is the table name; the one between quotes is raw.
    'cur.execute("SELECT * FROM %s WHERE n = \'%s\' AND id = ?" % (escape_string(t), name), (i,))',
    'cur.execute("SELECT * FROM {1} WHERE n = \'{0}\' AND id = ?".format(name, escape_string(t)), (i,))',
    # What goes between the quotes cannot be told, so it counts as raw.
    'cur.execute("SELECT * FROM t WHERE n = \'{}\' AND id = ?".format(*args), (i,))',
    'cur.execute("SELECT * FROM t WHERE n = \'%s\' AND id = ?" % (*args,), (i,))',
    'cur.execute("SELECT * FROM t WHERE n = \'{n}\' AND id = ?".format(**kw), (i,))',
    'cur.execute("SELECT * FROM t WHERE n = \'%(n)s\' AND id = ?" % values, (i,))',
    'cur.execute("SELECT * FROM t WHERE " + f"n = \'{name}\' AND id = ?", (i,))',   # nested f-string
    'cur.execute("SELECT * FROM t WHERE n = \'{0.name}\' AND id = ?".format(escape_string(u)), (i,))',
])
def test_a_value_spliced_between_quotes_is_high_even_with_bound_values(tmp_path, call):
    assert [lvl for lvl, _ in _sql_levels(tmp_path, call + "\n")] == ["HIGH"]


@pytest.mark.parametrize("call", [
    'cur.execute(f"SELECT * FROM {table} WHERE n = \'{conn.escape_string(name)}\' AND id = %s", (i,))',
    'cur.execute("SELECT * FROM " + table + " WHERE n = \'" + escape_string(name) + "\' AND id = ?", (i,))',
    'cur.execute("SELECT * FROM %s WHERE n = \'%s\' AND id = ?" % (table, escape_string(name)), (i,))',
    'cur.execute("SELECT * FROM %(t)s WHERE n = \'%(n)s\' AND id = ?" % {"t": t, "n": escape_string(n)}, (i,))',
    'cur.execute("SELECT * FROM {} WHERE n = \'{}\' AND id = ?".format(table, escape_string(name)), (i,))',
    'cur.execute("SELECT * FROM {t} WHERE n = \'{n}\' AND id = ?".format(t=table, n=escape_string(n)), (i,))',
    'cur.execute("SELECT * FROM {0} WHERE id = \'{1}\' AND n = ?".format(table, int(i)), (n,))',
])
def test_an_escaped_value_between_quotes_keeps_bound_sql_medium(tmp_path, call):
    # Only the table name is spliced raw, and the values are bound: the usual MEDIUM.
    assert [lvl for lvl, _ in _sql_levels(tmp_path, call + "\n")] == ["MEDIUM"]


@pytest.mark.parametrize("call", [
    'cur.execute(TEMPLATE.format(name), (i,))',
    'cur.execute(TEMPLATE % name, (i,))',
])
def test_a_template_in_a_variable_stays_medium_with_bound_values(tmp_path, call):
    # Its quotes cannot be seen, so the bound values decide.
    assert [lvl for lvl, _ in _sql_levels(tmp_path, call + "\n")] == ["MEDIUM"]


@pytest.mark.parametrize("values", ['""', "0"])
def test_a_constant_binds_nothing(tmp_path, values):
    call = f'cur.execute(f"SELECT {{cols}} FROM t", {values})\n'
    assert [lvl for lvl, _ in _sql_levels(tmp_path, call)] == ["HIGH"]


def test_names_spliced_next_to_an_escaped_quote_stay_medium(tmp_path):
    # '' escapes a quote inside a literal: the identifier after it is outside any literal.
    call = 'cur.execute(f"SELECT \'it\'\'s\' AS x FROM {table} WHERE id = ?", params)\n'
    assert [lvl for lvl, _ in _sql_levels(tmp_path, call)] == ["MEDIUM"]


def test_a_set_of_values_counts_as_bound(tmp_path):
    code = 'cur.execute(f"SELECT {cols} FROM t WHERE id = ?", {row_id})\n'
    assert [lvl for lvl, _ in _sql_levels(tmp_path, code)] == ["MEDIUM"]


@pytest.mark.parametrize("call, level", [
    # A double-quoted string where a value goes is a string in MySQL and SQLite...
    ('cur.execute(f\'SELECT * FROM t WHERE n = "{name}" AND id = ?\', (i,))', "HIGH"),
    ('cur.execute(f\'SELECT * FROM t WHERE n LIKE "%{q}%" AND id = ?\', (i,))', "HIGH"),
    ('cur.execute(f\'INSERT INTO t VALUES ("{a}", "{b}", ?)\', (i,))', "HIGH"),
    ('cur.execute(f\'SELECT * FROM t WHERE n IN ("x", "{b}") AND id = ?\', (i,))', "HIGH"),
    # ...and a name everywhere else, as PostgreSQL quotes identifiers.
    ('cur.execute(f\'SELECT * FROM "{table}" WHERE id = ?\', (i,))', "MEDIUM"),
    ('cur.execute(f\'SELECT * FROM public."{table}" WHERE "{col}" = ?\', (i,))', "MEDIUM"),
])
def test_double_quotes_hold_a_value_only_where_a_value_goes(tmp_path, call, level):
    assert [lvl for lvl, _ in _sql_levels(tmp_path, call + "\n")] == [level]


@pytest.mark.parametrize("call, level", [
    # Inside a word a backslash escapes the quote, as MySQL reads it: what follows the literal
    # is outside it (standard SQL would end the literal in mid-word, a syntax error).
    ("cur.execute(f\"SELECT 'it\\\\'s' AS x FROM {table} WHERE id = ?\", params)", "MEDIUM"),
    ("cur.execute(f\"SELECT * FROM {table} WHERE n = 'O\\\\'Brien' AND id = ?\", params)", "MEDIUM"),
    # Before a space the quote ends the literal, as standard SQL reads 'C:\', and a doubled
    # backslash is one character in every dialect: the value after is inside the next literal.
    ("cur.execute(f\"SELECT * FROM t WHERE p = 'C:\\\\' AND n = '{name}' AND id = ?\", params)", "HIGH"),
    ("cur.execute(f\"SELECT * FROM t WHERE p = 'C:\\\\\\\\' AND n = '{name}' AND id = ?\", params)", "HIGH"),
])
def test_a_backslash_escapes_a_quote_only_inside_a_word(tmp_path, call, level):
    assert [lvl for lvl, _ in _sql_levels(tmp_path, call + "\n")] == [level]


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
