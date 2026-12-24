import ast
import io
import os
import re
import tokenize
from typing import AbstractSet, Any, Dict, Iterable, Iterator, List, Optional, Set, Tuple

from ..common.secret_values import (
    distinctive_part,
    is_auth_credential,
    is_ordinary_name,
    is_token_like,
    looks_fabricated,
    looks_like_prose,
    names_a_location,
)
from ..common.sources import is_test_file as is_test_path


class ConfigManager:
    """
    Safe configuration loading, plus detection of secrets and credentials hardcoded in source
    code or configuration files.
    """

    # Key names that suggest a secret. The trailing \w* lets 'aws_secret_access_key' match
    # through 'secret'. 'auth' must end the word or carry a credential suffix, so that
    # 'AUTHENTIC' or 'AUTHOR' are not flagged; 'token' must not continue as 'tokenize' or
    # 'tokenizer', which name a text splitter (SQLite FTS5, NLP), not a credential.
    _SECRET_KEY_NAMES = (
        r'(?:api[_-]?key|secret|password|passwd|passphrase|token(?!i[sz])'
        r'|auth(?:[_-]?(?:token|key|secret|code|header|pw|pass)\w*)?(?![A-Za-z0-9])'
        r'|credential|access[_-]?key|client[_-]?secret|private[_-]?key)\w*'
    )

    # 'password_field_name' holds the name of a field, not a secret.
    _NAMES_A_FIELD_RE = re.compile(
        r'(?i)_(?:name|names|field|fields|label|column|header|key_name|param|attr)$'
    )

    # Values that are not real secrets: configuration templates, environment variable
    # references and illustrative placeholders from documentation. Spanish placeholders
    # (tu-, aqui, ejemplo) are listed because the tool is also used on Spanish codebases.
    _PLACEHOLDER_RE = re.compile(
        r"^(?:"
        r"\s*"                                       # Empty or whitespace only.
        r"|[xX*.\-_]+"                               # Masking filler used in examples (xxxx, ****, ----).
        r"|<[^>]*>"                                  # Manual substitution markers (<your-password>).
        r"|\{\{?[^}]*\}?\}"                          # Template interpolation ({{var}}, {var}).
        r"|%[sdrf]"                                  # printf-style format specifiers (%s).
        r"|\$\{?[A-Za-z_][A-Za-z0-9_]*\}?"           # Environment variable references ($VAR, ${VAR}).
        r"|(?:tu|your|my|the)[-_ ].*"                # Possessive phrasing typical of sample files (your-secret-here).
        r"|.*(?:aqui|here|placeholder|example|ejemplo|changeme|change[-_]me"
        r"|replace[-_]me|todo|tbd|dummy|sample|fake|redacted).*"
        r"|(?:none|null|nil|false|true|test|demo)"
        r"|.{0,7}"                                   # Shorter than eight characters: too short to be a real secret.
        r")$",
        re.IGNORECASE,
    )

    SECRET_PATTERNS = [
        # --- Provider-specific tokens: their distinctive prefix makes false positives rare ---
        (r'\bAKIA[0-9A-Z]{16}\b', "AWS access key (AKIA)"),
        (r'\bASIA[0-9A-Z]{16}\b', "AWS temporary access key (ASIA)"),
        (r'(?i)aws[\w-]*(?:secret|private)[\w-]*\s*[:=]\s*["\'][A-Za-z0-9/+=]{40}["\']',
         "AWS secret key"),
        (r'\bgh[pousr]_[A-Za-z0-9]{36,}\b', "GitHub token"),
        (r'\bgithub_pat_[A-Za-z0-9_]{22,}\b', "GitHub token (fine-grained)"),
        (r'\bxox[baprs]-[A-Za-z0-9-]{10,}\b', "Slack token"),
        (r'hooks\.slack\.com/services/[A-Za-z0-9/_-]{20,}', "Slack webhook"),
        (r'\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,}\b', "Stripe API key"),
        (r'\bAIza[0-9A-Za-z_-]{35}\b', "Google API key"),
        (r'\bsk-ant-[A-Za-z0-9_-]{20,}\b', "Anthropic API key"),
        (r'\bsk-(?!ant-)[A-Za-z0-9_-]{20,}\b', "OpenAI API key"),
        (r'\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b', "SendGrid API key"),
        (r'\bnpm_[A-Za-z0-9]{36}\b', "npm token"),
        (r'\bpypi-[A-Za-z0-9_-]{32,}\b', "PyPI token"),
        (r'\bglpat-[A-Za-z0-9_-]{20,}\b', "GitLab token"),

        # --- Unambiguous structural signatures: the syntax alone gives the secret away, so
        # they do not depend on the variable name and skip the placeholder filter ---
        (r'-----BEGIN\s+(?:[A-Z]+\s+)?PRIVATE KEY-----', "Embedded private key (PEM)"),
        (r'\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b', "JSON Web Token (JWT)"),
        (r'([a-zA-Z0-9_-]{24}\.[a-zA-Z0-9_-]{6}\.[a-zA-Z0-9_-]{27})', "Possible Discord-style token"),
        (r'(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|ftp)://[^:@/\s]+:[^@/\s]+@',
         "Credential inside a connection URL"),
        (r'(?i)(?:proxy-)?authorization\s*["\']?\s*[:=]\s*["\']\s*(?:basic|bearer)\s+[A-Za-z0-9._~+/=-]{16,}',
         "Credential in an Authorization header"),

        # --- Generic, keyed by name. Double-quoted, single-quoted and bare keys use separate
        # patterns so a match cannot jump across quotes in UI calls such as
        # Label("Password:", classes="field-label") ---
        (r'(?i)"([A-Za-z0-9_-]*' + _SECRET_KEY_NAMES + r')"\s*:\s*["\']([^"\'\r\n]+)["\']',
         "Possible embedded secret"),
        (r"(?i)'([A-Za-z0-9_-]*" + _SECRET_KEY_NAMES + r")'\s*:\s*[\"']([^\"'\r\n]+)[\"']",
         "Possible embedded secret"),
        (r'(?i)(?:^|(?<=[\s,({\[;.]))([A-Za-z0-9_-]*' + _SECRET_KEY_NAMES + r')(?:\s*:\s+|\s*=\s*)["\']([^"\'\r\n]+)["\']',
         "Possible embedded secret"),
    ]

    # The placeholder filter only applies to the generic patterns at the end of the list;
    # provider-specific patterns are already unambiguous thanks to their prefix.
    _GENERIC_PATTERN_START = len(SECRET_PATTERNS) - 3
    _COMPILED_SECRET_PATTERNS = [(re.compile(pat), desc) for pat, desc in SECRET_PATTERNS]

    # A .env file writes its values without quotes ('API_KEY=Zq8v...', 'export DB_PASSWORD=...'),
    # which the generic patterns above require. Only there: elsewhere a bare 'name=value' is as
    # often code or a command line as a setting. The value ends at a space or a '#' comment.
    _ENV_ASSIGNMENT_RE = re.compile(
        r'(?i)^\s*(?:export\s+)?([A-Za-z0-9_-]*' + _SECRET_KEY_NAMES + r')\s*=\s*([^\s"\'#][^\s#]*)'
    )

    _PROTECTED_ENV_KEYS = {
        "PATH", "PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP",
        "LD_PRELOAD", "LD_LIBRARY_PATH", "IFS",
    }
    _VALID_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

    @staticmethod
    def parse_env_file(filepath: str) -> Dict[str, str]:
        """
        Read and validate the variables in a .env file without touching os.environ.
        Invalid names and variables that could hijack the interpreter (PATH, LD_PRELOAD...)
        are skipped.
        """
        env_vars: Dict[str, str] = {}
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                lines = f.read().splitlines()
        except (FileNotFoundError, IsADirectoryError, OSError):
            return {}

        for raw in lines:
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            if not ConfigManager._VALID_ENV_KEY_RE.match(key):
                continue
            if key.upper() in ConfigManager._PROTECTED_ENV_KEYS:
                continue
            env_vars[key] = val.strip().strip('"').strip("'")
        return env_vars

    @staticmethod
    def load_env_file(filepath: str, *, override: bool = False) -> Dict[str, str]:
        """
        Read a .env file and export its variables to os.environ. Variables already present in
        the environment are left alone unless override=True. Returns everything read from the
        file.
        """
        env_vars = ConfigManager.parse_env_file(filepath)
        for key, val in env_vars.items():
            if override or key not in os.environ:
                os.environ[key] = val
        return env_vars

    @staticmethod
    def audit_config_dict(config: Dict[str, Any]) -> List[Tuple[str, str, str]]:
        """
        Look for insecure values and weak keys in a configuration mapping.
        Returns a list of (key, risk level, recommendation) tuples.
        """
        findings = []

        for key, value in config.items():
            key_lower = str(key).lower()
            str_val = str(value)

            # Credential-like keys whose value is trivial, a well-known default, or too short.
            # An empty value means "not set" (normal in a template), not a short key.
            if any(k in key_lower for k in ['secret', 'key', 'token', 'password']) and str_val.strip():
                if str_val.lower() in ['admin', '123456', 'secret', 'changeme', 'default', 'root']:
                    findings.append((key, "HIGH", f"The value of '{key}' is insecure or a known default ('{str_val}'). Use environment variables."))
                elif len(str_val) < 16:
                    findings.append((key, "MEDIUM", f"The key or secret '{key}' is short ({len(str_val)} characters). Use at least 32 random characters."))

            # Debug or testing switches turned on, which must be off in production.
            if key_lower in ['debug', 'testing'] and str_val.lower() in ['true', '1', 'yes']:
                findings.append((key, "HIGH", f"The '{key}' option is enabled. It must be disabled in production."))

        return findings

    @staticmethod
    def _redact_line(line: str, match: re.Match, is_generic: bool) -> str:
        """Mask the detected secret in the line, then truncate the line for display."""
        raw = line.rstrip("\r\n")
        if is_generic and match.lastindex and match.lastindex >= 2:
            val = match.group(2)
            redacted = (val[:3] + "***REDACTED***") if len(val) > 3 else "***REDACTED***"
            masked = raw[:match.start(2)] + redacted + raw[match.end(2):]
        else:
            matched_text = match.group(0)
            if "-----BEGIN" in matched_text:
                masked = raw
            elif "://" in matched_text and "@" in matched_text:
                scheme_user, _, _ = matched_text.rpartition(":")
                redacted = f"{scheme_user}:***REDACTED***@"
                masked = raw[:match.start(0)] + redacted + raw[match.end(0):]
            else:
                prefix = matched_text[:3] if len(matched_text) > 6 else ""
                redacted = f"{prefix}***REDACTED***"
                masked = raw[:match.start(0)] + redacted + raw[match.end(0):]
        stripped = masked.strip()
        return stripped[:60] + "..." if len(stripped) > 60 else stripped

    @staticmethod
    def _is_env_file(filepath: str) -> bool:
        """'.env', '.env.production', 'prod.env' or direnv's '.envrc', by base name."""
        name = filepath.replace("\\", "/").rsplit("/", 1)[-1].lower()
        return name in (".env", ".envrc") or name.startswith(".env.") or name.endswith(".env")

    @staticmethod
    def _match_secret_line(line: str, **context: Any) -> Optional[Tuple[str, str]]:
        """
        Look for a secret in one line and return (description, masked line), or None. The
        context is that of _secret_matches.
        """
        for desc, match, is_generic in ConfigManager._secret_matches(line, **context):
            return desc, ConfigManager._redact_line(line, match, is_generic)
        return None

    @staticmethod
    def _secret_matches(line: str, *, is_test_file: bool, is_python_code: bool = False,
                        in_docstring: bool = False,
                        annotation_cols: AbstractSet[int] = frozenset(),
                        is_env_file: bool = False) -> Iterator[Tuple[str, re.Match, bool]]:
        """
        The secrets in one line, most specific pattern first: (description, match, is_generic).

        Provider-specific matches count even inside comments and docstrings. In test files they
        are skipped only when the token was typed by hand (looks_fabricated): tests exercise
        redaction with tokens like 'sk-abc123DEF456...', while a real key there is still a leak.

        Generic key-name matches are ignored in comments, docstrings and test files, where
        sample credentials are expected; when the value is prose ('"HASS_TOKEN": "Home
        Assistant (smart home)"'); and, in Python code, when the line is a bare annotation
        ('auth: "AuthManager"' names a type), or the value is a string the parser saw as an
        annotation ('def f(auth: "AuthManager")'): annotation_cols holds the columns where such
        strings start on this line. is_python_code is False for the lines inside a multi-line
        string: they hold data (embedded YAML, INI), where that shape is a setting. In a .env
        file (is_env_file) a value without quotes counts too, with the same filters.
        """
        is_comment = in_docstring or ConfigManager._is_comment(line)
        for pos, (pattern, desc) in enumerate(ConfigManager._COMPILED_SECRET_PATTERNS):
            is_generic = pos >= ConfigManager._GENERIC_PATTERN_START
            if is_generic and (is_comment or is_test_file):
                continue
            # Every match, not only the first: a cleared value (a description, a hand-typed
            # test key) must not hide a real secret later on the same line, as in minified JSON.
            for match in pattern.finditer(line):
                if is_generic:
                    if ConfigManager._is_cleared_generic(line, match, is_python_code=is_python_code,
                                                         annotation_cols=annotation_cols):
                        continue
                elif is_test_file and looks_fabricated(match.group(0)):
                    continue
                yield desc, match, is_generic
        if is_env_file and not (is_comment or is_test_file):
            env_match = ConfigManager._ENV_ASSIGNMENT_RE.match(line)
            if env_match and not ConfigManager._is_cleared_generic(line, env_match, is_python_code=False):
                yield "Possible embedded secret", env_match, True

    @staticmethod
    def _is_cleared_generic(line: str, match: re.Match, *, is_python_code: bool,
                            annotation_cols: AbstractSet[int] = frozenset()) -> bool:
        """
        True when a generic key-name match is not a credential (see _match_secret_line). A key
        that names a field ('auth_header') usually holds a label, but not when its value is an
        Authorization credential ('Basic dXNlcjpwYXNz'). A URL or a path says where a secret is
        ('TOKEN_URL', 'SECRET_KEY_FILE'), unless it carries one (see names_a_location).
        """
        key, value = match.group(1), match.group(2)
        return bool(
            key.lower() == value.strip().lower()
            or ConfigManager._PLACEHOLDER_RE.match(value)
            or (ConfigManager._NAMES_A_FIELD_RE.search(key) and not is_auth_credential(value))
            or looks_like_prose(value, key)
            or names_a_location(value)
            or (is_python_code and ConfigManager._is_annotation(line, match, annotation_cols))
        )

    # The pieces of a forward-reference type (see _reads_as_type). Neither has a nested
    # quantifier, so both run in linear time on any input.
    _TYPE_NAME_RE = re.compile(r"[A-Za-z_][\w.]*")
    _TYPE_ARGS_RE = re.compile(r"[\w.\[\], |]*")

    @staticmethod
    def _reads_as_type(value: str) -> bool:
        """
        A forward-reference type: a dotted name, optionally subscripted, or several joined with
        '|' ('AuthManager', 'core.auth.AuthManager', 'Optional[Dict[str, Token]]', 'Token | None').

        Parsed by hand rather than with one regex: a pattern that allows ']' and '|' inside the
        brackets and also repeats on '|' backtracks exponentially, and the value comes from the
        scanned file, which may be hostile ('A[a]|A[a]|...!' took seconds per line).
        """
        parts: List[str] = []
        depth = start = 0
        for i, char in enumerate(value):
            if char == "[":
                depth += 1
            elif char == "]":
                depth -= 1
                if depth < 0:
                    return False
            elif char == "|" and depth == 0:
                parts.append(value[start:i])
                start = i + 1
        if depth:
            return False
        parts.append(value[start:])
        for part in parts:
            part = part.strip()
            name = ConfigManager._TYPE_NAME_RE.match(part)
            if not name:
                return False
            subscript = part[name.end():]
            if subscript and not (subscript[0] == "[" and subscript[-1] == "]"
                                  and ConfigManager._TYPE_ARGS_RE.fullmatch(subscript[1:-1])):
                return False
        return True

    @staticmethod
    def _is_annotation(line: str, match: re.Match, annotation_cols: AbstractSet[int] = frozenset()) -> bool:
        """
        'name: "Type"' with a type in the string: an annotation with a forward reference, where
        a hardcoded secret is written 'name = "..."'. Either the statement starts the line, or
        the parser saw an annotation string start where the value's quote is (annotation_cols:
        a parameter in 'def f(auth: "T")', an attribute in 'self.auth: "T"'). By column, not by
        name: in 'def f(token: "Token", d={"token": "..."})' the dict value is no annotation.
        The value must read as a type: 'auth_token: "abcdef1234567890abcd"' is still key
        material, whatever the syntax says.
        """
        if not match.lastindex or match.lastindex < 2:
            return False
        separator = line[match.end(1):match.start(2) - 1]
        if ":" not in separator or "=" in separator:
            return False
        if line[:match.start(1)].strip() and match.start(2) - 1 not in annotation_cols:
            return False
        value = match.group(2).strip()
        return ConfigManager._reads_as_type(value) and not is_token_like(value)

    # f-strings (3.12+) and t-strings (3.14+) arrive as START ... END tokens instead of STRING.
    _STRING_START_TOKENS = frozenset(
        getattr(tokenize, name) for name in ("FSTRING_START", "TSTRING_START") if hasattr(tokenize, name))
    _STRING_END_TOKENS = frozenset(
        getattr(tokenize, name) for name in ("FSTRING_END", "TSTRING_END") if hasattr(tokenize, name))

    @staticmethod
    def _python_string_lines(text: str) -> Tuple[Set[int], Set[int]]:
        """
        Two sets of lines (1-based) of Python source:
        - docstring lines, covered by bare string statements, which document rather than
          configure: generic matches there are ignored like comments. A string that is assigned
          or passed somewhere is code and keeps being scanned.
        - lines that begin inside a multi-line string, docstring or not. Their text is data
          (embedded YAML, INI), not Python, so 'password: "..."' there is no annotation.
        Both are empty when the source does not tokenize: every line is then treated as code.
        """
        docstrings: Set[int] = set()
        in_string: Set[int] = set()
        try:
            tokens = list(tokenize.generate_tokens(io.StringIO(text).readline))
        except (tokenize.TokenError, SyntaxError):
            return docstrings, in_string
        skip = (tokenize.NL, tokenize.COMMENT)
        statement_start = (tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT, tokenize.ENCODING)
        previous = tokenize.NEWLINE
        open_strings: List[int] = []   # first lines of the f-strings being read, innermost last
        for i, tok in enumerate(tokens):
            if tok.type == tokenize.STRING:
                in_string.update(range(tok.start[0] + 1, tok.end[0] + 1))
            elif tok.type in ConfigManager._STRING_START_TOKENS:
                open_strings.append(tok.start[0])
            elif tok.type in ConfigManager._STRING_END_TOKENS and open_strings:
                in_string.update(range(open_strings.pop() + 1, tok.end[0] + 1))
            if tok.type in skip:
                continue
            if tok.type == tokenize.STRING and previous in statement_start:
                j = i + 1
                while j < len(tokens) and tokens[j].type in skip:
                    j += 1
                if j == len(tokens) or tokens[j].type in (tokenize.NEWLINE, tokenize.ENDMARKER):
                    docstrings.update(range(tok.start[0], tok.end[0] + 1))
            previous = tok.type
        return docstrings, in_string

    @staticmethod
    def _string_annotations(text: str) -> Dict[int, Set[int]]:
        """
        Where string annotations start, by line: the columns (in characters) of the strings
        that annotate parameters ('def f(self, auth: "AuthManager")', also in signatures split
        over several lines) and attributes or variables ('self.auth: "AuthManager"'). Empty
        when the source does not parse.
        """
        found: Dict[int, Set[int]] = {}
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            return found
        lines = text.split("\n")   # the line numbering of the parser and of the scan
        for node in ast.walk(tree):
            if isinstance(node, (ast.arg, ast.AnnAssign)):
                annotation = node.annotation
                if isinstance(annotation, ast.Constant) and isinstance(annotation.value, str):
                    # The parser counts columns in UTF-8 bytes; the scan, in characters.
                    line = lines[annotation.lineno - 1]
                    col = annotation.col_offset
                    if not line.isascii():
                        col = len(line.encode("utf-8")[:col].decode("utf-8", errors="ignore"))
                    found.setdefault(annotation.lineno, set()).add(col)
        return found

    # Python sources up to this size are read whole and parsed, to find docstrings, multi-line
    # strings and annotations. Bigger ones (generated code, data dumped into a .py) and every
    # other format are read one line at a time, so memory does not grow with the file; a big
    # .py then has every line treated as code, as when it does not parse.
    _MAX_PARSED_SOURCE_BYTES = 5 * 1024 * 1024

    @staticmethod
    def _lines_with_context(filepath: str) -> Iterator[Tuple[int, str, Dict[str, Any]]]:
        """Each line of a file with its number and the context _secret_matches needs. Raises OSError."""
        is_test_file = is_test_path(filepath)
        is_env_file = ConfigManager._is_env_file(filepath)
        is_python = filepath.lower().endswith(".py")
        # utf-8-sig drops a leading byte order mark (Windows editors write one), which
        # would otherwise stop the tokenizer and the parser on line 1.
        with open(filepath, "r", encoding="utf-8-sig", errors="ignore") as f:
            docstrings: Set[int] = set()
            in_string: Set[int] = set()
            annotations: Dict[int, Set[int]] = {}
            lines: Iterable[str] = f
            if is_python and os.fstat(f.fileno()).st_size <= ConfigManager._MAX_PARSED_SOURCE_BYTES:
                text = f.read()
                docstrings, in_string = ConfigManager._python_string_lines(text)
                annotations = ConfigManager._string_annotations(text)
                # StringIO splits on '\n' only, like iterating the file does:
                # str.splitlines() would also split on form feeds and U+2028 and shift
                # every line number after them.
                lines = io.StringIO(text)
            for idx, line in enumerate(lines, 1):
                yield idx, line, {
                    "is_test_file": is_test_file, "is_python_code": is_python and idx not in in_string,
                    "in_docstring": idx in docstrings, "annotation_cols": annotations.get(idx, frozenset()),
                    "is_env_file": is_env_file,
                }

    @staticmethod
    def scan_file_for_secrets(filepath: str) -> List[Tuple[int, str, str]]:
        """
        Scan a file for embedded keys and credentials.
        Returns a list of (line number, detected pattern, masked snippet). Line 0 marks a file
        that could not be read.
        """
        findings: List[Tuple[int, str, str]] = []
        try:
            for idx, line, context in ConfigManager._lines_with_context(filepath):
                hit = ConfigManager._match_secret_line(line, **context)
                if hit is not None:
                    desc, masked_line = hit
                    findings.append((idx, desc, masked_line))
        except FileNotFoundError:
            return [(0, "Read error", f"File '{filepath}' does not exist.")]
        except OSError as exc:
            # A file unreadable because of permissions or encoding must not produce an empty
            # list: the caller would take that as "scanned and clean".
            findings.append((0, "Read error", str(exc)))

        return findings

    # More lines than the longest private key in use needs (RSA 16384 takes about 200).
    _PEM_MAX_LINES = 400

    @staticmethod
    def secret_values(filepath: str) -> Dict[int, Set[str]]:
        """
        The values behind the findings of scan_file_for_secrets, unmasked and by line, to look
        for them elsewhere: they must never be printed or stored. Every secret of a line is
        included, although only one is reported. A line whose value cannot be told is left out.
        """
        found: Dict[int, Set[str]] = {}
        key_line = 0             # where the private key being read starts, 0 outside of one
        key_text: List[str] = []

        def close_key() -> None:
            body = distinctive_part("".join(key_text))
            if body:
                found.setdefault(key_line, set()).add(body)

        try:
            for idx, line, context in ConfigManager._lines_with_context(filepath):
                if key_line:
                    key_text.append(line)
                for _, match, is_generic in ConfigManager._secret_matches(line, **context):
                    if "-----BEGIN" in match.group(0):
                        if key_line:
                            close_key()
                        key_line, key_text = idx, [line[match.start():]]
                    elif is_generic:
                        found.setdefault(idx, set()).add(match.group(2))
                    else:
                        # The last word: some patterns include the name ('Authorization: "Bearer ...').
                        found.setdefault(idx, set()).add(re.split(r"[\s\"']+", match.group(0).strip("\"'"))[-1])
                if key_line and ("-----END" in key_text[-1] or len(key_text) >= ConfigManager._PEM_MAX_LINES):
                    close_key()
                    key_line = 0
        except OSError:
            return {}
        if key_line:
            close_key()
        return found

    # What precedes a value given to a secret-looking name: 'DB_PASSWORD: "', 'token='.
    _SECRET_NAME_BEFORE_RE = re.compile(r'(?i)' + _SECRET_KEY_NAMES + r'["\']?\s*[:=]\s*["\']?$')
    _NAME_CONTEXT_BYTES = 100

    @staticmethod
    def shows_secret(content: bytes, value: str) -> bool:
        """
        Whether some content reveals a secret value. Any occurrence does, unless the value is
        also an everyday name ('postgres'): then only where it is given to a secret-looking name.
        """
        raw = value.encode("utf-8")
        at = content.find(raw)
        if at < 0 or not is_ordinary_name(value):
            return at >= 0
        while at >= 0:
            before = content[max(0, at - ConfigManager._NAME_CONTEXT_BYTES):at].decode("utf-8", errors="ignore")
            after = content[at + len(raw):at + len(raw) + 1]
            if not (after.isalnum() or after in (b"_", b"-")) and ConfigManager._SECRET_NAME_BEFORE_RE.search(before):
                return True
            at = content.find(raw, at + len(raw))
        return False

    # Comment prefixes of the supported source and configuration formats (.py, .sh, .yml,
    # .ini, .sql, .js, .c). '--' must be followed by whitespace so that PEM armour lines
    # ('-----BEGIN ... PRIVATE KEY-----') are not mistaken for comments.
    _COMMENT_RE = re.compile(r'^\s*(?:#|//|--\s|;|/\*|\*\s)')

    @staticmethod
    def _is_comment(line: str) -> bool:
        return bool(ConfigManager._COMMENT_RE.match(line))
