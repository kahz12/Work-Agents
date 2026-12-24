import ast
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from typing import (
    Any,
    Callable,
    Dict,
    FrozenSet,
    Iterator,
    List,
    NamedTuple,
    Optional,
    Sequence,
    Set,
    Tuple,
    Union,
)

from ..common.handlers import silent_return
from ..common.imports import ImportMap, attr_chain
from ..common.secret_values import distinctive_part, looks_like_prose, names_a_location
from ..common.sources import is_test_file


def _has_keyword(call: ast.Call, name: str) -> bool:
    return any(kw.arg == name for kw in call.keywords)


def _keyword_is(call: ast.Call, name: str, value: bool) -> bool:
    """True when the call passes `name=value` as a literal (verify=False, shell=True...)."""
    return any(
        kw.arg == name and isinstance(kw.value, ast.Constant) and kw.value.value is value
        for kw in call.keywords
    )


def _is_built_string(node: ast.AST) -> bool:
    """Text built at runtime: an f-string, a `+` concatenation or `%` formatting."""
    return isinstance(node, ast.JoinedStr) or (
        isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod))
    )


def _open_mode(call: ast.Call) -> Optional[str]:
    """Mode of an open() call: 'r' when omitted, None when it is not a literal."""
    mode = call.args[1] if len(call.args) >= 2 else next((kw.value for kw in call.keywords if kw.arg == "mode"), None)
    if mode is None:
        return "r"
    return mode.value if isinstance(mode, ast.Constant) and isinstance(mode.value, str) else None


def _handler_nodes(body: List[ast.stmt]):
    """Nodes in an except body, without descending into functions or classes defined there."""
    pending: List[ast.AST] = list(body)
    while pending:
        node = pending.pop()
        yield node
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            pending.extend(ast.iter_child_nodes(node))


def _propagates_or_logs(body: List[ast.stmt]) -> bool:
    """
    True when the handler re-raises (raise, raise X from e) or logs the traceback
    (logger.exception, exc_info=True). Ruff's BLE001 does not flag those handlers either.
    """
    for node in _handler_nodes(body):
        if isinstance(node, ast.Raise):
            return True
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute) and node.func.attr == "exception":
                return True
            if any(kw.arg == "exc_info" and not (isinstance(kw.value, ast.Constant) and not kw.value.value)
                   for kw in node.keywords):
                return True
    return False


def _uses_name(body: List[ast.stmt], name: Optional[str]) -> bool:
    """True when the handler body reads the caught exception: it reports, stores or inspects it."""
    return bool(name) and any(
        isinstance(node, ast.Name) and node.id == name and isinstance(node.ctx, ast.Load)
        for node in _handler_nodes(body)
    )


# Calls whose result is safe to splice into SQL text: numbers, and identifier quoting.
_SQL_NUMERIC_CALLS = frozenset({"int", "float", "len", "bool"})
# Quoting helpers are recognised by how their name starts ('_quote_ident', 'quote_identifier',
# 'escape_string'), never by a substring: 'unquote' decodes %27 into a quote, 'unescape' undoes
# escaping, and plain 'quote'/'escape' are shlex.quote, re.escape or html.escape, none of which
# makes a value safe for SQL.
_SQL_QUOTING_PREFIXES = ("quote_", "escape_")
# Helpers with that prefix that escape for a URL or for HTML, plus the modules that hold them.
_NOT_SQL_QUOTING_CALLS = frozenset({"quote_plus", "quote_from_bytes", "escape_silent"})
_NOT_SQL_QUOTING_MODULES = frozenset({"re", "html", "shlex", "urllib", "markupsafe", "xml"})


def _is_sql_safe_piece(node: ast.AST) -> bool:
    """
    A value that cannot carry SQL syntax: a constant, a number from int()/float()/len(), or the
    result of a quoting helper (sqlite's _quote_ident, psycopg's quote_ident, a project's
    escape_identifier), which exists precisely to make an identifier safe to splice.
    """
    if isinstance(node, ast.Constant):
        return True
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    if isinstance(func, ast.Name):
        name = func.id
    elif isinstance(func, ast.Attribute):
        name = func.attr
        if attr_chain(func.value).split(".")[0] in _NOT_SQL_QUOTING_MODULES:
            return False
    else:
        return False
    if name in _SQL_NUMERIC_CALLS:
        return True
    name = name.lstrip("_").lower()
    return name.startswith(_SQL_QUOTING_PREFIXES) and name not in _NOT_SQL_QUOTING_CALLS


# printf placeholders (%s, %(name)s, %d) and str.format fields ({}, {0}, {name!r}); '%%', '{{'
# and '}}' are literal text. Group 1 is the key of a '%(name)s' placeholder.
_PERCENT_FIELD_RE = re.compile(r"%(?:\(([^)]*)\))?[-+ #0-9.]*[sdifrxXeEgGcoa]")
_FORMAT_FIELD_RE = re.compile(r"\{[^{}]*\}")


def _percent_fields(node: ast.BinOp, text: str) -> Iterator[Tuple[int, int, Optional[ast.AST]]]:
    """
    (start, end, value) for each placeholder of 'text % values', its span in text and what
    fills it: by key for '%(name)s', in order otherwise. The value is None when it cannot be told.
    """
    values, index = node.right, 0
    unpacked = isinstance(values, ast.Tuple) and any(isinstance(e, ast.Starred) for e in values.elts)
    for field in _PERCENT_FIELD_RE.finditer(text):
        key, value = field.group(1), None
        if key is not None:
            if isinstance(values, ast.Dict):
                value = next((v for k, v in zip(values.keys, values.values)
                              if isinstance(k, ast.Constant) and k.value == key), None)
        else:
            if isinstance(values, ast.Tuple):
                if not unpacked and index < len(values.elts):
                    value = values.elts[index]
            elif index == 0:
                value = values
            index += 1
        yield field.start(), field.end(), value


def _format_fields(node: ast.Call, text: str) -> Iterator[Tuple[int, int, Optional[ast.AST]]]:
    """
    (start, end, value) for each field of 'text.format(...)': '{}' takes the next
    positional argument, '{0}' one by position, '{name}' a keyword. The value is None when it
    cannot be told: unpacked arguments, or '{0.attr}' and '{0[key]}', which splice a part of it.
    """
    unpacked = any(isinstance(a, ast.Starred) for a in node.args)
    index = 0
    for field in _FORMAT_FIELD_RE.finditer(text):
        name = re.split(r"[!:]", field.group(0)[1:-1], maxsplit=1)[0]
        if not name:
            name = str(index)
            index += 1
        value: Optional[ast.AST] = None
        if name.isdigit():
            if not unpacked and int(name) < len(node.args):
                value = node.args[int(name)]
        elif name.isidentifier():   # not '0.attr' or 'name[key]'
            value = next((kw.value for kw in node.keywords if kw.arg == name), None)
        yield field.start(), field.end(), value


class _Splice(NamedTuple):
    """A value spliced into SQL text (None when it cannot be told which one)."""
    value: Optional[ast.AST]


# What a double-quoted string follows when it holds a value rather than a name. MySQL (and
# SQLite, as a fallback) read "..." as a string, PostgreSQL and standard SQL as an identifier:
# 'name = "{name}"' and 'VALUES ("{a}", "{b}")' are values in any dialect that accepts them,
# 'FROM "{table}"' is a name. A comparison, LIKE, or a VALUES (...) or IN (...) list.
_SQL_VALUE_BEFORE_RE = re.compile(
    r"(?:[=<>]|\bI?LIKE|\b(?:VALUES|IN)\s*\((?:[^()]*,)?)\s*$", re.IGNORECASE)
# How much of the text before a quote is enough to tell its position.
_SQL_CONTEXT_CHARS = 200


def _inside_literals(segments: Sequence[Union[str, _Splice]]) -> List[Tuple[bool, Optional[ast.AST]]]:
    """
    For each splice in a SQL text, whether it lands inside a string literal: a single-quoted
    one, or a double-quoted one where a value goes (see _SQL_VALUE_BEFORE_RE).

    '' and "" escape a quote, as in standard SQL. A backslash escapes the next character only
    when standard SQL could not mean it: '\\\\' is one backslash in MySQL, and "\\'" escapes
    the quote inside a word ('it\\'s', 'O\\'Brien'), where standard SQL would end the literal
    in mid-word. 'C:\\' ends with its quote, as in standard SQL.
    """
    found: List[Tuple[bool, Optional[ast.AST]]] = []
    quote = ""                  # the quote of the literal being read, or "" outside literals
    double_holds_value = False
    before = ""                 # the end of the text read so far, splices written as 'x'
    for segment in segments:
        if isinstance(segment, _Splice):
            found.append((quote == "'" or (quote == '"' and double_holds_value), segment.value))
            before = (before + "x")[-_SQL_CONTEXT_CHARS:]
            continue
        i = 0
        while i < len(segment):
            char = segment[i]
            if not quote:
                if char in "'\"":
                    quote = char
                    context = (before + segment[:i])[-_SQL_CONTEXT_CHARS:]
                    double_holds_value = char == '"' and bool(_SQL_VALUE_BEFORE_RE.search(context))
            elif char == "\\" and segment[i + 1:i + 2] == "\\":
                i += 1
            elif char == "\\" and segment[i + 1:i + 2] == quote and segment[i + 2:i + 3].isalnum():
                i += 1
            elif char == quote:
                quote = ""
            i += 1
        before = (before + segment)[-_SQL_CONTEXT_CHARS:]
    return found


def _template_text(expr: ast.AST) -> Optional[str]:
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        return expr.value.replace("%%", "").replace("{{", "").replace("}}", "")
    return None


def _spliced_values(node: ast.AST) -> Optional[List[Tuple[bool, Optional[ast.AST]]]]:
    """
    The values spliced into a SQL string built by hand, each with whether it lands inside a
    string literal (see _inside_literals): "name = '{name}'", "LIKE '%{q}%'",
    "name = '" + name + "'". A value is None when it cannot be told which one fills a field
    (see _percent_fields, _format_fields).

    None when the text itself is not written out ('template % values', 'TEMPLATE.format(x)')
    or node is no construction (a literal, a plain variable).
    """
    segments: List[Union[str, _Splice]] = []
    if isinstance(node, ast.JoinedStr) or (isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add)):
        # Concatenated pieces and f-strings, also nested: "SELECT * FROM t WHERE " + f"a = '{a}'".
        pieces: List[ast.AST] = []
        stack: List[ast.AST] = [node]
        while stack:
            current = stack.pop()
            if isinstance(current, ast.BinOp) and isinstance(current.op, ast.Add):
                stack.extend((current.right, current.left))
            elif isinstance(current, ast.JoinedStr):
                stack.extend(reversed(current.values))
            elif isinstance(current, ast.FormattedValue):
                pieces.append(current.value)
            else:
                pieces.append(current)
        for piece in pieces:
            if isinstance(piece, ast.Constant) and isinstance(piece.value, str):
                segments.append(piece.value)
            else:
                segments.append(_Splice(piece))
        return _inside_literals(segments)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        text = _template_text(node.left)
        if text is None:
            return None
        fields = _percent_fields(node, text)
    elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        text = _template_text(node.func.value)
        if text is None:
            return None
        fields = _format_fields(node, text)
    else:
        return None
    last = 0
    for start, end, value in fields:
        segments += [text[last:start], _Splice(value)]
        last = end
    segments.append(text[last:])
    return _inside_literals(segments)


def _is_safe_value(value: Optional[ast.AST]) -> bool:
    return value is not None and _is_sql_safe_piece(value)


def _splices_inside_quotes(node: ast.AST) -> bool:
    """
    True when a value is spliced inside a SQL string literal ('{name}', or "{name}" where a
    value goes). That is where a value goes, never a table or column name, so binding other
    parameters does not make it any less injectable. A value that a quoting helper escaped, or
    a number, is safe there ("name = '{conn.escape_string(name)}'").
    """
    return any(inside and not _is_safe_value(value) for inside, value in _spliced_values(node) or [])


def _construction_kind(node: ast.AST) -> Optional[str]:
    """How a string is built, as the findings name it, or None when it is not built by hand."""
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return "string concatenation"
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        return "dynamic formatting (%)"
    if isinstance(node, ast.JoinedStr):
        return "f-string"
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return "dynamic formatting (.format)"
    return None


def _sql_construction(node: ast.AST) -> Optional[str]:
    """
    How a SQL statement was assembled by hand, or None for a literal, a plain variable, or a
    statement that splices only safe values, whatever the syntax: f"... {int(n)}",
    "... " + quote_ident(t), "... %d" % int(n) and "... {}".format(len(rows)) are all fine.
    """
    how = _construction_kind(node)
    if how is None:
        return None
    values = _spliced_values(node)
    if values is not None and all(_is_safe_value(value) for _, value in values):
        return None
    return how


# --- Rule constants -------------------------------------------------------------------------

DANGEROUS_FUNCTIONS = frozenset({"eval", "exec"})
HTTP_CLIENT_LIBS = frozenset({"requests", "httpx"})
HTTP_METHODS = frozenset({"get", "post", "put", "delete", "patch", "head", "request"})
RANDOM_GENERATORS = frozenset({"choice", "choices", "randint", "random", "randrange", "getrandbits", "sample"})
SENSITIVE_RANDOM_HINTS = ("nonce", "salt", "otp")

# Fully qualified names of the standard-library urlopen. A `.urlopen` method on some other
# object (yt-dlp's YoutubeDL, a custom opener) applies its own timeout, so it is not flagged.
URLLIB_URLOPEN = frozenset({"urllib.request.urlopen", "urllib2.urlopen", "six.moves.urllib.request.urlopen"})
_URLOPEN_MODULES = frozenset(name.rsplit(".", 1)[0] for name in URLLIB_URLOPEN)

# Base classes whose visit_* methods implement the visitor protocol and are documented there.
_VISITOR_BASES = frozenset({"NodeVisitor", "NodeTransformer"})

# Name fragments that suggest a credential, and metadata suffixes that only name a column or a
# UI label ("password_field" holds the name of a field, not a password).
SECRET_NAME_HINTS = (
    "password", "passwd", "passphrase", "secret", "api_key", "apikey",
    "token", "credential", "access_key", "client_secret", "private_key",
)
FIELD_NAME_SUFFIXES = ("_name", "_names", "_field", "_fields", "_label", "_column", "_header", "_param", "_attr")
# Placeholder values used in docs and templates, in English and Spanish. They are not secrets
# even when the key name looks like one.
_PLACEHOLDERS = ("changeme", "change_me", "your", "tu-", "tu_", "placeholder", "example",
                 "ejemplo", "todo", "tbd", "dummy", "sample", "fake", "redacted", "aqui", "here")

# Messages shared by several rules. Other modules recognise findings by their text
# (audits._TOPICS, rules._MESSAGE_RULES, reporting._SAST_SARIF_RULES), so rewording a message
# here means updating the regular expressions in those tables as well.
BLOCKING_IN_ASYNC = "Blocking synchronous call inside an 'async def' function (it blocks the event loop)."
URLOPEN_WITHOUT_TIMEOUT = "Call to 'urlopen()' without an explicit 'timeout' (DoS risk)."
BROAD_EXCEPT = "Use of 'except Exception:'. Catch more specific exceptions instead."
BROAD_EXCEPT_REPORTED = (
    "Use of 'except Exception:' that reports the error. Acceptable at a boundary (CLI, SDK, thread); "
    "elsewhere, catch more specific exceptions."
)
BROAD_EXCEPT_SILENT_RETURN = (
    "Use of 'except Exception:' that silently returns {value}, hiding the error. "
    "Catch more specific exceptions, or log the error."
)
TOCTOU = (
    "Possible TOCTOU race condition: 'os.path.exists' followed by 'open()' for writing. "
    "The file can change between the check and the open (for example, it can be swapped for a "
    "symlink); use open(..., 'x') to create it only if it does not exist yet."
)

Issue = Tuple[int, str, str]


# --- Traversal state ------------------------------------------------------------------------

def _nothing() -> None:
    return None


class AnalysisState:
    """
    Per-file traversal state: what the rules need to know about the node being visited, plus
    the list where they record their findings.

    CodeQualityChecker updates it through enter() before visiting each node's children. Rules
    read it and report through issue(); the only rule that mutates it is the one that records,
    in checked_paths, the paths tested with os.path.exists(), which the TOCTOU rule reads later.
    """

    def __init__(self, filename: str) -> None:
        self.filename = filename
        self.is_test = is_test_file(filename)
        self.issues: List[Issue] = []
        # Line and literal of each hardcoded secret reported (see hardcoded_secret_values).
        self.secrets: List[Tuple[int, ast.Constant]] = []
        # Empty until enter() visits the module. It is traversal data, not an injected collaborator.
        self.imports = ImportMap("")  # agentes: ignore[SOLID-DIP]
        # Classes and functions enclosing the current node, outermost first.
        self.scopes: List[ast.AST] = []
        # True inside the body of an `async def`, but not inside a plain function nested in it.
        self.in_async = False
        # id() of the open() calls whose file is closed for us: inside a `with`, registered on an
        # ExitStack, or closed by a try statement. They are collected when the enclosing scope is
        # entered, so the set is complete before the call itself is visited.
        self.managed_opens: Set[int] = set()
        # Variables tested with os.path.exists() or isfile() in the current function.
        self.checked_paths: Set[str] = set()

    def issue(self, line: int, level: str, message: str) -> None:
        self.issues.append((line, level, message))

    def secret(self, line: int, where: str, value: Optional[ast.AST]) -> None:
        """Report a hardcoded secret. The message says where it is, never its value."""
        self.issue(line, "HIGH", f"Possible hardcoded secret in {where}.")
        if isinstance(value, ast.Constant):
            self.secrets.append((line, value))

    def enter(self, node: ast.AST) -> Callable[[], object]:
        """
        Prepare the state for visiting node's children and return the callback that restores
        it afterwards. Only modules (their imports), `with` blocks (their open() calls), classes
        and functions (which open a new scope) change the state.
        """
        if isinstance(node, ast.Module):
            self.imports = ImportMap.from_tree(node)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            self.managed_opens.update(id(item.context_expr) for item in node.items if _is_open_call(item.context_expr))
        elif isinstance(node, ast.ClassDef):
            self.scopes.append(node)
            return self.scopes.pop
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return self._enter_function(node)
        return _nothing

    def _enter_function(self, node: Union[ast.FunctionDef, ast.AsyncFunctionDef]) -> Callable[[], object]:
        """A function starts with no checked paths and records whether its body is asynchronous."""
        self.managed_opens |= _managed_opens(node)
        saved = (self.checked_paths, self.in_async)
        self.checked_paths, self.in_async = set(), isinstance(node, ast.AsyncFunctionDef)
        self.scopes.append(node)

        def restore() -> None:
            self.scopes.pop()
            self.checked_paths, self.in_async = saved

        return restore


def _is_open_call(node: Optional[ast.AST]) -> bool:
    return isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "open"


def _closed_names(stmts: List[ast.stmt]) -> Set[str]:
    """Names X for which these statements contain an X.close() call."""
    names = set()
    for stmt in stmts:
        for sub in ast.walk(stmt):
            if (isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute) and sub.func.attr == "close"
                    and isinstance(sub.func.value, ast.Name)):
                names.add(sub.func.value.id)
    return names


def _managed_opens(func: ast.AST) -> Set[int]:
    """
    id() of the open() calls in func that do not need a `with` because the file is closed anyway:

    - `f = open(...)` followed by a try whose finally calls `f.close()`;
    - or a try whose except handlers and else branch all call `f.close()` (closing before a
      rename, for instance);
    - `stack.enter_context(open(...))` inside an ExitStack.
    """
    managed: Set[int] = set()
    assigned: Dict[str, List[ast.Call]] = {}
    try_types = tuple(t for t in (getattr(ast, "Try", None), getattr(ast, "TryStar", None)) if t)
    closed: Set[str] = set()
    for sub in ast.walk(func):
        if isinstance(sub, (ast.Assign, ast.AnnAssign)):
            targets = sub.targets if isinstance(sub, ast.Assign) else [sub.target]
            if len(targets) == 1 and isinstance(targets[0], ast.Name) and isinstance(sub.value, ast.Call) \
                    and _is_open_call(sub.value):
                assigned.setdefault(targets[0].id, []).append(sub.value)
        elif isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute) and sub.func.attr == "enter_context":
            managed.update(id(arg) for arg in sub.args if _is_open_call(arg))
        elif isinstance(sub, try_types):
            if sub.finalbody:
                closed |= _closed_names(sub.finalbody)
            if sub.handlers and sub.orelse:
                every_handler = set.intersection(*(_closed_names(h.body) for h in sub.handlers))
                closed |= every_handler & _closed_names(sub.orelse)
    for name in closed & assigned.keys():
        managed.update(id(call) for call in assigned[name])
    return managed


# --- Function rules -------------------------------------------------------------------------

def _needs_docstring(state: AnalysisState, node: Union[ast.FunctionDef, ast.AsyncFunctionDef]) -> bool:
    """
    True for a public-API function that documents nothing itself. Exempt: private functions
    and tests; functions nested in another function; overrides of a method documented
    elsewhere (@override, visit_* on an ast.NodeVisitor); and property setters and deleters,
    which are documented on the getter.
    """
    if state.is_test or node.name.startswith(("_", "test_")) or ast.get_docstring(node):
        return False
    if any(isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)) for scope in state.scopes):
        return False
    decorators = {attr_chain(d).rsplit(".", 1)[-1] for d in node.decorator_list if attr_chain(d)}
    if decorators & {"override", "setter", "deleter"}:
        return False
    parent = state.scopes[-1] if state.scopes else None
    if isinstance(parent, ast.ClassDef) and (node.name.startswith("visit_") or node.name == "generic_visit"):
        bases = {attr_chain(b).rsplit(".", 1)[-1] for b in parent.bases if attr_chain(b)}
        return not bases & _VISITOR_BASES
    return True


def _rule_missing_docstring(state: AnalysisState, node: Union[ast.FunctionDef, ast.AsyncFunctionDef]) -> None:
    if _needs_docstring(state, node):
        state.issue(node.lineno, "LOW", f"Public function '{node.name}' has no docstring.")


def _rule_too_many_args(state: AnalysisState, node: Union[ast.FunctionDef, ast.AsyncFunctionDef]) -> None:
    """Count positional parameters, excluding self and cls."""
    count = sum(1 for a in node.args.args if a.arg not in ("self", "cls"))
    if count > 5:
        state.issue(node.lineno, "MEDIUM", f"Function '{node.name}' takes {count} arguments (recommended maximum: 5).")


def _rule_mutable_default(state: AnalysisState, node: Union[ast.FunctionDef, ast.AsyncFunctionDef]) -> None:
    """A list, dict or set default is created once and shared by every call."""
    defaults = [*node.args.defaults, *(d for d in node.args.kw_defaults if d is not None)]
    if any(isinstance(d, (ast.List, ast.Dict, ast.Set)) for d in defaults):
        state.issue(node.lineno, "MEDIUM",
                    f"Function '{node.name}' uses a mutable default argument (list/dict/set); use None instead.")


# --- Exception rules ------------------------------------------------------------------------

def _is_silencing_body(body: List[ast.stmt]) -> bool:
    """True when the body is just `pass` or `...`."""
    if len(body) != 1:
        return False
    stmt = body[0]
    if isinstance(stmt, ast.Pass):
        return True
    return isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and stmt.value.value is Ellipsis


def _rule_bare_except(state: AnalysisState, node: ast.ExceptHandler) -> None:
    if node.type is None:
        state.issue(node.lineno, "HIGH",
                    "Use of a bare 'except:'. It catches every exception, including ones nobody meant to handle.")


def _rule_broad_except(state: AnalysisState, node: ast.ExceptHandler) -> None:
    """
    Grade `except Exception` by what the handler does with the error: silencing it, or
    returning an empty value in its place, is the serious case; reporting it is normal at a
    boundary; re-raising it or logging the traceback hides nothing, so it is not flagged.

    In a test, catching Exception is how the test checks what gets through, and its assertions
    decide the result: only a handler that makes the error vanish is reported there.
    """
    if not (isinstance(node.type, ast.Name) and node.type.id == "Exception"):
        return
    returned = silent_return(node.body)
    if _is_silencing_body(node.body):
        state.issue(node.lineno, "HIGH", "Use of 'except Exception: pass', which silences errors.")
    elif returned is not None:
        state.issue(node.lineno, "MEDIUM", BROAD_EXCEPT_SILENT_RETURN.format(value=returned))
    elif state.is_test or _propagates_or_logs(node.body):
        return
    elif _uses_name(node.body, node.name):
        state.issue(node.lineno, "LOW", BROAD_EXCEPT_REPORTED)
    else:
        state.issue(node.lineno, "MEDIUM", BROAD_EXCEPT)


# --- Call rules -----------------------------------------------------------------------------

def _rule_call(state: AnalysisState, node: ast.Call) -> None:
    """
    Run the rule chain that matches the callee: a bare name (eval(), open()...) or an attribute
    (os.system(), requests.get()...). Within a chain, the first rule whose condition matches
    owns the call even if it reports nothing: yaml.load with SafeLoader, for example, must not
    fall through to the remaining rules.
    """
    func = node.func
    if isinstance(func, ast.Name):
        for name_rule in NAME_CALL_RULES:
            if name_rule(state, node, func.id):
                return
    elif isinstance(func, ast.Attribute):
        owner = func.value.id if isinstance(func.value, ast.Name) else None
        for attribute_rule in ATTRIBUTE_CALL_RULES:
            if attribute_rule(state, node, func.attr, owner):
                return


def _is_urllib_urlopen(state: AnalysisState, func: ast.AST) -> bool:
    """True when the callee is urllib's urlopen, resolved through the module's own imports."""
    if isinstance(func, ast.Name):
        if func.id in state.imports.names:
            return state.imports.names[func.id] in URLLIB_URLOPEN
        # Without an explicit import, the bare name can only come from `from urllib.request import *`.
        return func.id == "urlopen" and bool(state.imports.star & _URLOPEN_MODULES)
    chain = attr_chain(func)
    return bool(chain) and state.imports.resolve(chain) in URLLIB_URLOPEN


def _check_blocking_in_async(state: AnalysisState, node: ast.Call) -> None:
    if state.in_async:
        state.issue(node.lineno, "MEDIUM", BLOCKING_IN_ASYNC)


def _check_urlopen(state: AnalysisState, node: ast.Call) -> None:
    # urlopen takes the timeout as its third positional argument.
    if not (len(node.args) >= 3 or _has_keyword(node, "timeout")):
        state.issue(node.lineno, "MEDIUM", URLOPEN_WITHOUT_TIMEOUT)
    _check_blocking_in_async(state, node)


def _writes(node: ast.Call) -> bool:
    """
    True when open() writes or creates the file, or when its mode is not a literal. Reading
    after an existence check only risks a FileNotFoundError, not an exploitable race.
    """
    mode = _open_mode(node)
    return mode is None or any(flag in mode for flag in "wax+")


# Rules for calls to a bare name: (state, call, name) -> True when the rule owns the call.

def _call_dynamic_exec(state: AnalysisState, node: ast.Call, name: str) -> bool:
    if name not in DANGEROUS_FUNCTIONS:
        return False
    state.issue(node.lineno, "CRITICAL", f"Use of the dynamic code execution function '{name}()'.")
    return True


def _call_open(state: AnalysisState, node: ast.Call, name: str) -> bool:
    """open() outside a `with`, with a hand-built path, or right after an existence check."""
    if name != "open":
        return False
    if id(node) not in state.managed_opens:
        state.issue(node.lineno, "MEDIUM",
                    "Call to 'open()' outside a 'with' context manager (risk of leaking file descriptors).")
    if not node.args:
        return True
    path = node.args[0]
    if _is_built_string(path):
        state.issue(node.lineno, "MEDIUM",
                    "File opened with a dynamically built path; validate it with Path.resolve() "
                    "to prevent path traversal.")
    elif isinstance(path, ast.Name) and path.id in state.checked_paths and _writes(node):
        state.issue(node.lineno, "MEDIUM", TOCTOU)
    return True


def _call_urlopen(state: AnalysisState, node: ast.Call, name: str) -> bool:
    """urlopen imported from urllib under its own name or an alias (from urllib.request import urlopen as uo)."""
    if not _is_urllib_urlopen(state, node.func):
        return False
    _check_urlopen(state, node)
    return True


# Rules for calls to an attribute: (state, call, attribute, owner name or None) -> True when the
# rule owns the call.

def _attr_path_check(state: AnalysisState, node: ast.Call, attr: str, owner: Optional[str]) -> bool:
    """os.path.exists(x) / isfile(x): remember x so that a later open(x) can be flagged (TOCTOU)."""
    if not (_is_os_path_check(node.func) and node.args and isinstance(node.args[0], ast.Name)):
        return False
    state.checked_paths.add(node.args[0].id)
    return True


def _attr_pickle(state: AnalysisState, node: ast.Call, attr: str, owner: Optional[str]) -> bool:
    if not (attr == "loads" and owner == "pickle"):
        return False
    state.issue(node.lineno, "CRITICAL", "Unsafe use of 'pickle.loads()' (deserialising untrusted data).")
    return True


def _attr_os_command(state: AnalysisState, node: ast.Call, attr: str, owner: Optional[str]) -> bool:
    if not (owner == "os" and attr in ("system", "popen")):
        return False
    state.issue(node.lineno, "CRITICAL", f"Unsafe command execution with 'os.{attr}()' (command injection risk).")
    return True


def _attr_yaml_load(state: AnalysisState, node: ast.Call, attr: str, owner: Optional[str]) -> bool:
    if not (owner == "yaml" and attr == "load"):
        return False
    if not _has_safe_yaml_loader(node):
        state.issue(node.lineno, "HIGH", "Unsafe use of 'yaml.load()' without SafeLoader (use yaml.safe_load).")
    return True


def _attr_weak_hash(state: AnalysisState, node: ast.Call, attr: str, owner: Optional[str]) -> bool:
    if not (owner == "hashlib" and attr in ("md5", "sha1")):
        return False
    if not _keyword_is(node, "usedforsecurity", False):
        state.issue(node.lineno, "MEDIUM", f"Weak cryptographic hash 'hashlib.{attr}()' (use SHA-256 or stronger).")
    return True


def _attr_http_client(state: AnalysisState, node: ast.Call, attr: str, owner: Optional[str]) -> bool:
    """requests or httpx: unverified TLS, a missing timeout, or a blocking call inside a coroutine."""
    if not (owner in HTTP_CLIENT_LIBS and attr in HTTP_METHODS):
        return False
    if _keyword_is(node, "verify", False):
        state.issue(node.lineno, "HIGH", "TLS verification disabled ('verify=False') in an HTTP request.")
    if not _has_keyword(node, "timeout"):
        state.issue(node.lineno, "MEDIUM", "HTTP request without an explicit 'timeout' (DoS risk).")
    _check_blocking_in_async(state, node)
    return True


def _attr_urlopen(state: AnalysisState, node: ast.Call, attr: str, owner: Optional[str]) -> bool:
    if not (attr == "urlopen" and _is_urllib_urlopen(state, node.func)):
        return False
    _check_urlopen(state, node)
    return True


def _attr_sleep_in_async(state: AnalysisState, node: ast.Call, attr: str, owner: Optional[str]) -> bool:
    if not (owner == "time" and attr == "sleep" and state.in_async):
        return False
    state.issue(node.lineno, "MEDIUM", BLOCKING_IN_ASYNC)
    return True


def _attr_shell(state: AnalysisState, node: ast.Call, attr: str, owner: Optional[str]) -> bool:
    if not (attr in ("Popen", "run", "call") and owner == "subprocess"):
        return False
    if _keyword_is(node, "shell", True):
        state.issue(node.lineno, "HIGH", "Subprocess started with 'shell=True' (command injection risk).")
    return True


def _attr_sql(state: AnalysisState, node: ast.Call, attr: str, owner: Optional[str]) -> bool:
    """Hand-built SQL passed to execute(): concatenation, %, an f-string or .format."""
    if not (attr in ("execute", "executemany") and node.args):
        return False
    how = _sql_construction(node.args[0])
    if not how:
        return True
    if _binds_parameters(node) and not _splices_inside_quotes(node.args[0]):
        # The author already binds the values; what is spliced is usually a column or table
        # name. Still worth a look (dict keys from a request would be injectable), but it is
        # not the classic value-in-the-string injection. A value spliced between quotes is
        # exactly that injection, whatever else is bound.
        state.issue(node.lineno, "MEDIUM",
                    f"Possible SQL injection: {how} in execute(), although the values are bound as "
                    "parameters. Check that the spliced names do not come from user input.")
    else:
        state.issue(node.lineno, "HIGH", f"Possible SQL injection: {how} in execute().")
    return True


# Keyword names DB-API drivers use for the bound values (sqlite3, psycopg, MySQLdb...).
_SQL_PARAMETER_KEYWORDS = frozenset({"parameters", "params", "args", "vars"})


def _binds_parameters(node: ast.Call) -> bool:
    """
    execute(sql, values) with values that may hold something: a non-empty literal collection,
    or an expression (a variable, a call), usually a list built up before the call. A constant
    ("", 0, None) binds nothing.
    """
    values: Optional[ast.AST] = node.args[1] if len(node.args) > 1 else next(
        (kw.value for kw in node.keywords if kw.arg in _SQL_PARAMETER_KEYWORDS), None)
    if values is None or isinstance(values, ast.Constant):
        return False
    if isinstance(values, (ast.Tuple, ast.List, ast.Set)):
        return bool(values.elts)
    if isinstance(values, ast.Dict):
        return bool(values.keys)
    return True


def _attr_jinja(state: AnalysisState, node: ast.Call, attr: str, owner: Optional[str]) -> bool:
    """Jinja templates rendered without a guarantee that autoescape is on."""
    if not (attr in ("render", "from_string") and owner and "jinja" in owner.lower()):
        return False
    state.issue(node.lineno, "MEDIUM", "Jinja render/from_string call: make sure autoescape is enabled.")
    return True


def _is_os_path_check(func_node: ast.AST) -> bool:
    return (
        isinstance(func_node, ast.Attribute)
        and func_node.attr in ("exists", "isfile")
        and isinstance(func_node.value, ast.Attribute)
        and func_node.value.attr == "path"
        and isinstance(func_node.value.value, ast.Name)
        and func_node.value.value.id == "os"
    )


def _is_safe_yaml_loader(loader_node: ast.AST) -> bool:
    if isinstance(loader_node, ast.Name):
        return loader_node.id in ("SafeLoader", "CSafeLoader")
    if isinstance(loader_node, ast.Attribute):
        return loader_node.attr in ("SafeLoader", "CSafeLoader")
    return False


def _has_safe_yaml_loader(node: ast.Call) -> bool:
    """yaml.load with Loader=SafeLoader (or CSafeLoader), as a keyword or as the second argument."""
    if any(kw.arg == "Loader" and _is_safe_yaml_loader(kw.value) for kw in node.keywords):
        return True
    return len(node.args) >= 2 and _is_safe_yaml_loader(node.args[1])


# --- Secret and assert rules ----------------------------------------------------------------

def _names_a_secret(name: str) -> bool:
    low = name.lower()
    if low.endswith(FIELD_NAME_SUFFIXES):
        return False
    # 'tokenize' and 'tokenizer' name a text splitter (SQLite FTS5, NLP), not a credential.
    low = low.replace("tokeniz", "").replace("tokenis", "")
    return any(k in low for k in SECRET_NAME_HINTS)


def _is_real_secret_value(node: Optional[ast.AST], name: str = "") -> bool:
    """
    A string constant long enough to be a credential that is not an obvious placeholder, nor
    prose: {"HASS_TOKEN": "Home Assistant (smart home)"} maps a variable to its description.
    """
    if not (isinstance(node, ast.Constant) and isinstance(node.value, str)):
        return False
    val = node.value.strip()
    if len(val) < 8 or looks_like_prose(val, name) or names_a_location(val):
        return False
    low = val.lower()
    if any(low.startswith(r) or low == r for r in _PLACEHOLDERS):
        return False
    if val.startswith("<") and val.endswith(">"):
        return False
    if val.startswith("$") or (val.startswith("{") and val.endswith("}")):
        return False
    return set(val) - set("xX*-_.") != set()


def _uses_insecure_random(value: ast.AST) -> bool:
    """True when the expression calls one of the random.* generators."""
    for sub in ast.walk(value):
        if (
            isinstance(sub, ast.Call)
            and isinstance(sub.func, ast.Attribute)
            and isinstance(sub.func.value, ast.Name)
            and sub.func.value.id == "random"
            and sub.func.attr in RANDOM_GENERATORS
        ):
            return True
    return False


def _names_sensitive_random(name: str) -> bool:
    """A secret-like name, or one for material that must also be unpredictable (nonce, salt, otp)."""
    if _names_a_secret(name):
        return True
    low = name.lower()
    return not low.endswith(FIELD_NAME_SUFFIXES) and any(k in low for k in SENSITIVE_RANDOM_HINTS)


def _check_secret_target(state: AnalysisState, target: ast.AST, value: Optional[ast.AST], lineno: int) -> None:
    """
    Check an assignment to a secret-looking variable or attribute: a real literal value is an
    embedded secret (except in tests), and a value produced by random.* is predictable material.
    """
    if value is None:
        return
    name = target.id if isinstance(target, ast.Name) else target.attr if isinstance(target, ast.Attribute) else None
    if not name:
        return
    if not state.is_test and _names_a_secret(name) and _is_real_secret_value(value, name):
        state.secret(lineno, f"'{name}'", value)
    elif _names_sensitive_random(name) and _uses_insecure_random(value):
        state.issue(lineno, "HIGH", "The 'random' module is used to generate sensitive material; use 'secrets' instead.")


def _rule_secret_in_assign(state: AnalysisState, node: ast.Assign) -> None:
    """Plain and chained assignments: PASSWORD = "..." or a = b = "..."."""
    for target in node.targets:
        _check_secret_target(state, target, node.value, node.lineno)


def _rule_secret_in_annassign(state: AnalysisState, node: ast.AnnAssign) -> None:
    """Annotated assignments (API_KEY: str = "..."); a bare annotation has no value to check."""
    _check_secret_target(state, node.target, node.value, node.lineno)


def _rule_secret_in_dict(state: AnalysisState, node: ast.Dict) -> None:
    """Keys of a dict literal ({"token": "..."}), which never go through an assignment."""
    if state.is_test:
        return
    for key, value in zip(node.keys, node.values):
        if isinstance(key, ast.Constant) and isinstance(key.value, str) \
                and _names_a_secret(key.value) and _is_real_secret_value(value, key.value):
            state.secret(node.lineno, f"key '{key.value}'", value)


def _rule_secret_in_keyword(state: AnalysisState, node: ast.keyword) -> None:
    """Keyword arguments (connect(password="...")): the secret goes straight into the call."""
    if not state.is_test and node.arg and _names_a_secret(node.arg) \
            and _is_real_secret_value(node.value, node.arg):
        state.secret(getattr(node.value, "lineno", 0), f"argument '{node.arg}'", node.value)


def _rule_assert(state: AnalysisState, node: ast.Assert) -> None:
    if not state.is_test:
        state.issue(node.lineno, "LOW",
                    "Use of assert (stripped under python -O); do not rely on it for validation in production code.")


# --- Rule tables ----------------------------------------------------------------------------

Rule = Callable[[AnalysisState, Any], None]
NameCallRule = Callable[[AnalysisState, ast.Call, str], bool]
AttributeCallRule = Callable[[AnalysisState, ast.Call, str, Optional[str]], bool]

_FUNCTION_RULES: Tuple[Rule, ...] = (_rule_missing_docstring, _rule_too_many_args, _rule_mutable_default)

# Rules per node type. Findings for one node are reported in the order of its tuple.
RULES: Dict[type, Tuple[Rule, ...]] = {
    ast.FunctionDef: _FUNCTION_RULES,
    ast.AsyncFunctionDef: _FUNCTION_RULES,
    ast.ExceptHandler: (_rule_bare_except, _rule_broad_except),
    ast.Call: (_rule_call,),
    ast.Assert: (_rule_assert,),
    ast.Assign: (_rule_secret_in_assign,),
    ast.AnnAssign: (_rule_secret_in_annassign,),
    ast.Dict: (_rule_secret_in_dict,),
    ast.keyword: (_rule_secret_in_keyword,),
}

# Chains used by _rule_call: tried in order, and the first rule that returns True owns the call.
NAME_CALL_RULES: Tuple[NameCallRule, ...] = (_call_dynamic_exec, _call_open, _call_urlopen)
ATTRIBUTE_CALL_RULES: Tuple[AttributeCallRule, ...] = (
    _attr_path_check, _attr_pickle, _attr_os_command, _attr_yaml_load, _attr_weak_hash,
    _attr_http_client, _attr_urlopen, _attr_sleep_in_async, _attr_shell, _attr_sql, _attr_jinja,
)


class CodeQualityChecker(ast.NodeVisitor):
    """
    AST-based static analysis: Bandit-style security checks plus code-quality checks.

    Walks the tree in pre-order. At each node it runs the rules registered in RULES for that
    node type, updates the state through AnalysisState.enter() and visits the children. Adding
    a rule means adding a function to the tables; the traversal itself never changes. Findings
    are (line, level, message) tuples.
    """

    def __init__(self, filename: str) -> None:
        self.filename = filename
        # Each traversal owns its state; there is nothing to inject or swap out.
        self.state = AnalysisState(filename)  # agentes: ignore[SOLID-DIP]

    @property
    def issues(self) -> List[Issue]:
        """Findings in the order they were found."""
        return self.state.issues

    def visit(self, node: ast.AST) -> None:
        for rule in RULES.get(type(node), ()):
            rule(self.state, node)
        restore = self.state.enter(node)
        try:
            self.generic_visit(node)
        finally:
            restore()


def hardcoded_secret_values(filepath: str) -> Dict[int, Set[str]]:
    """
    The values behind the hardcoded secrets the AST rules report in a file, by the line of the
    finding, to look for them elsewhere: they must never be printed or stored. Empty when the
    file cannot be read or parsed.
    """
    try:
        with open(filepath, "r", encoding="utf-8") as fh:
            source = fh.read()
        checker = CodeQualityChecker(filepath)
        checker.visit(ast.parse(source, filename=filepath))
    except (OSError, SyntaxError, ValueError, RecursionError):
        return {}
    found: Dict[int, Set[str]] = {}
    for line, node in checker.state.secrets:
        # Also as written in the code, where an escape sequence is not the character it stands for.
        written = (ast.get_source_segment(source, node) or "").lstrip("rRbBuU").strip("\"'")
        for text in (str(node.value), written):
            part = distinctive_part(text)
            if part:
                found.setdefault(line, set()).add(part)
    return found


# In tests, assert (B101) and sample passwords (B105 to B107) are expected, and the AST engine
# does not flag them in test files either. So are fixtures that only look risky out of context:
# fixed paths under /tmp as test data (B108), urlopen() against a local test server (B310),
# binding to 0.0.0.0 in a container test (B104) and running tools such as git or ffmpeg to set
# up a scenario (B404, B603, B606, B607). None of it ships, and Bandit's own advice is to exclude
# tests from these checks.
_BANDIT_SKIPPED_IN_TESTS = frozenset({"B101", "B104", "B105", "B106", "B107", "B108", "B310",
                                      "B404", "B603", "B606", "B607"})
# Starting a process without a shell (B603 for subprocess, B606 for os.exec* and os.spawn*) is
# worth a look when what runs comes from data; when it is fixed in the code there is nothing to
# check (see _runs_only_fixed_code).
_BANDIT_PROCESS_WITHOUT_SHELL = frozenset({"B603", "B606"})
_BANDIT_HARDCODED_PASSWORD = frozenset({"B105", "B106", "B107"})

_SUBPROCESS_FUNCS = frozenset({"run", "Popen", "call", "check_call", "check_output"})
_OS_EXEC_FUNCS = frozenset({"execl", "execle", "execlp", "execlpe", "execv", "execve", "execvp", "execvpe"})
_OS_SPAWN_FUNCS = frozenset({"spawnl", "spawnle", "spawnlp", "spawnlpe", "spawnv", "spawnve", "spawnvp", "spawnvpe"})

_ETREE_READERS = frozenset({"parse", "iterparse", "fromstring", "fromstringlist", "XML", "XMLID", "XMLParser",
                            "XMLPullParser"})
_PICKLE_READERS = frozenset({"load", "loads", "Unpickler"})
_DOM_READERS = frozenset({"parse", "parseString"})
# Importing pickle, subprocess or an XML parser is not a risk by itself, and Bandit checks their
# use as well: the import warning (B403 to B409) only repeats, once per file, what is reported at
# the line that matters. But Bandit only knows some functions, and only when they are called:
# these are the ones that read data or start a process, by import warning and module.
_BANDIT_IMPORTS: Dict[str, Dict[str, FrozenSet[str]]] = {
    "B403": {"pickle": _PICKLE_READERS, "cPickle": _PICKLE_READERS,
             "dill": _PICKLE_READERS | {"load_session", "load_module", "load_module_asdict"},
             "shelve": frozenset({"open", "Shelf", "BsdDbShelf", "DbfilenameShelf"})},
    "B404": {"subprocess": _SUBPROCESS_FUNCS | {"getoutput", "getstatusoutput"}},
    "B405": {"xml.etree.ElementTree": _ETREE_READERS, "xml.etree.cElementTree": _ETREE_READERS},
    "B406": {"xml.sax": _DOM_READERS | {"make_parser"},
             "xml.sax.expatreader": frozenset({"create_parser", "ExpatParser"})},
    "B407": {"xml.dom.expatbuilder": _DOM_READERS | {"parseFragment", "parseFragmentString", "makeBuilder"}},
    "B408": {"xml.dom.minidom": _DOM_READERS},
    "B409": {"xml.dom.pulldom": _DOM_READERS},
}
# The results that show that Bandit did check a use: B301 for pickle, B602 to B607 for
# subprocess and B313 to B319 for XML.
_BANDIT_USES = frozenset({"B301", *(f"B{n}" for n in range(602, 608)), *(f"B{n}" for n in range(313, 320))})

# Calls and methods that only write a path in another way, and those that join their arguments.
_SAME_PATH_CALLS = frozenset({"str", "os.fspath", "os.path.abspath", "os.path.realpath", "os.path.normpath"})
_SAME_PATH_METHODS = frozenset({"resolve", "absolute", "as_posix"})
_JOINING_CALLS = frozenset({"Path", "pathlib.Path", "os.path.join"})
# Longest text put together from several pieces. Constants can be built from one another, and in a
# hostile file each could double the one before.
_MAX_FIXED_TEXT = 4096


# Programs that run code given in their arguments, with the options that take a value: what
# follows one of those is not the script.
_SHELL_VALUE_OPTIONS = frozenset({"-o", "+o", "-O", "+O", "--rcfile", "--init-file"})
_INTERPRETERS: Dict[str, FrozenSet[str]] = {
    **dict.fromkeys(("sh", "bash", "dash", "ash", "zsh", "ksh", "mksh", "fish", "csh", "tcsh"), _SHELL_VALUE_OPTIONS),
    "python": frozenset({"-W", "-X"}), "pypy": frozenset({"-W", "-X"}),
    "perl": frozenset({"-I"}), "ruby": frozenset({"-I", "-r", "-C"}), "php": frozenset({"-d", "-c"}),
    "node": frozenset({"-r", "--require", "--import", "-C"}), "lua": frozenset({"-l"}),
    **dict.fromkeys(("awk", "gawk", "mawk"), frozenset({"-F", "-v"})),
}
# Programs that run one of their arguments, or that hand them all to another shell to read.
_LAUNCHERS = frozenset({
    "env", "sudo", "doas", "su", "runuser", "pkexec", "ssh", "xargs", "parallel", "nohup", "nice", "ionice",
    "timeout", "time", "stdbuf", "setsid", "chroot", "nsenter", "unshare", "strace", "watch", "flock",
    "systemd-run", "gosu", "su-exec", "setpriv", "chpst", "busybox", "cmd", "powershell", "pwsh",
})


class _ProcessCall(NamedTuple):
    """The expressions a process is started with. arguments is None when the list is built elsewhere."""

    program: Optional[ast.AST]
    arguments: Optional[Sequence[ast.AST]]


def _bound_names(tree: ast.AST) -> "Counter[str]":
    """How many times a module gives a value to each name, in any scope."""
    names: "Counter[str]" = Counter()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            if not isinstance(node.ctx, ast.Load):
                names[node.id] += 1
        elif isinstance(node, ast.alias):
            names[node.asname or node.name.split(".")[0]] += 1
        elif isinstance(node, ast.arg):
            names[node.arg] += 1
        else:
            # Functions, classes, 'except ... as name' and the captures of a match statement.
            names.update(n for n in (getattr(node, "name", None), getattr(node, "rest", None)) if isinstance(n, str))
    return names


class _FixedTexts:
    """
    The texts a module fixes in its code: literals, sys.executable (as "python"), the module's
    own path, and what is built only from them, such as Path(__file__).parent / "tool.py" or a
    constant of the module with such a value.

    A constant is a name with a value at the top level of the module and no other one anywhere in
    it. If a function, a loop or an import may give it another value, it is not one.
    """

    def __init__(self, tree: ast.AST) -> None:
        self._constants: Dict[str, str] = {"__file__": "__file__"}
        bound = _bound_names(tree)
        # In order: a constant can only be built from the ones before it.
        for stmt in getattr(tree, "body", []):
            if not isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                continue
            targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
            text = self.of(stmt.value)
            if text is not None:
                self._constants.update((t.id, text) for t in targets if isinstance(t, ast.Name) and bound[t.id] == 1)

    def of(self, node: Optional[ast.AST]) -> Optional[str]:
        """The text of an expression, or None when it is not fixed in the code."""
        if isinstance(node, ast.Constant):
            return node.value if isinstance(node.value, str) else None
        if isinstance(node, ast.Name):
            return self._constants.get(node.id)
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Div)):
            return self._join("" if isinstance(node.op, ast.Add) else "/", [node.left, node.right])
        if isinstance(node, ast.JoinedStr):
            return self._join("", [v.value if isinstance(v, ast.FormattedValue) else v for v in node.values])
        if isinstance(node, ast.Call):
            return self._of_call(node)
        if isinstance(node, ast.Attribute):
            if attr_chain(node) == "sys.executable":
                return "python"
            return self._parent(node.value, 1) if node.attr == "parent" else None
        if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Attribute) and node.value.attr == "parents":
            index = node.slice.value if isinstance(node.slice, ast.Constant) else None
            return self._parent(node.value.value, index + 1) if isinstance(index, int) else None
        return None

    def _of_call(self, call: ast.Call) -> Optional[str]:
        chain = attr_chain(call.func)
        if chain in _SAME_PATH_CALLS and len(call.args) == 1:
            return self.of(call.args[0])
        if chain in _JOINING_CALLS:
            return self._join("/", call.args)
        if chain == "os.path.dirname" and len(call.args) == 1:
            return self._parent(call.args[0], 1)
        if isinstance(call.func, ast.Attribute) and call.func.attr in _SAME_PATH_METHODS and not call.args:
            return self.of(call.func.value)
        if isinstance(call.func, ast.Attribute) and call.func.attr == "joinpath":
            return self._join("/", [call.func.value, *call.args])
        return None

    def _join(self, separator: str, nodes: Sequence[ast.AST]) -> Optional[str]:
        pieces: List[str] = []
        for node in nodes:
            text = self.of(node)
            if text is None:
                return None
            pieces.append(text)
        joined = separator.join(pieces)
        return joined if len(joined) <= _MAX_FIXED_TEXT else None

    def _parent(self, node: ast.AST, levels: int) -> Optional[str]:
        """The folder that many levels above a path; "" once above what the code says of it."""
        text = self.of(node)
        if text is None or levels < 1:
            return None
        parts = re.split(r"[/\\]", text)
        return "/".join(parts[:-levels])


def _program_name(program: str) -> str:
    """'python' for '/usr/bin/python3.11', 'cmd' for 'C:\\Windows\\System32\\CMD.EXE'."""
    name = re.split(r"[/\\]", program)[-1].lower()
    if name.endswith(".exe"):
        name = name[:-4]
    return name.rstrip("0123456789.") or name


def _runs_only_fixed_code(call: _ProcessCall, fixed: _FixedTexts) -> bool:
    """
    Whether nothing that comes from data can choose what runs. The program must be fixed in the
    code and, when it runs others or interprets code, so must be what it is told to run: in
    ["bash", "-c", cmd] the program is fixed, but not the command. What comes after a fixed
    script is only data for it: ["python", "-m", "pytest", path].
    """
    program = fixed.of(call.program)
    if program is None:
        return False
    name = _program_name(program)
    if name not in _LAUNCHERS and name not in _INTERPRETERS:
        return True
    if call.arguments is None:
        return False
    texts = [fixed.of(argument) for argument in call.arguments]
    if name in _LAUNCHERS:
        return None not in texts
    is_value = False
    for text in texts:
        if text is None:
            return False
        if not is_value and not text.startswith(("-", "+")):
            return True   # the script, or the code after -c: the rest are its arguments
        is_value = not is_value and text in _INTERPRETERS[name]
    return True


def _elements(node: Optional[ast.AST]) -> Optional[List[ast.expr]]:
    return node.elts if isinstance(node, (ast.List, ast.Tuple)) else None


def _subprocess_call(call: ast.Call, fixed: _FixedTexts) -> _ProcessCall:
    """subprocess.run(args, bufsize, executable, ...): executable, when given, is the program that runs."""
    keywords = {kw.arg: kw.value for kw in call.keywords}
    argv = call.args[0] if call.args else keywords.get("args")
    executable = call.args[2] if len(call.args) > 2 else keywords.get("executable")
    if isinstance(executable, ast.Constant) and executable.value is None:
        executable = None
    parts = _elements(argv)
    if parts is None:
        # A string is the program itself; any other expression may be a list built elsewhere.
        return _ProcessCall(executable or argv, [] if fixed.of(argv) is not None else None)
    first = parts[0] if parts and not isinstance(parts[0], ast.Starred) else None
    return _ProcessCall(executable or first, parts[1:])


def _process_call(call: ast.Call, fixed: _FixedTexts) -> Optional[_ProcessCall]:
    """What a subprocess, os.exec* or os.spawn* call runs. None for any other call."""
    chain = attr_chain(call.func)
    owner, _, name = chain.rpartition(".")
    if name in _SUBPROCESS_FUNCS and (not owner or owner.endswith("subprocess")):
        return _subprocess_call(call, fixed)
    if owner not in ("", "os") or name not in _OS_EXEC_FUNCS | _OS_SPAWN_FUNCS:
        return None
    args = call.args[1:] if name in _OS_SPAWN_FUNCS else call.args   # os.spawn* takes the mode first
    if not args:
        return _ProcessCall(None, None)
    # After the program comes its own name again, in the list (execv) or as an argument (execl).
    argv = args[1:] if "l" in name[4:] else _elements(args[1]) if len(args) > 1 else None
    return _ProcessCall(args[0], None if argv is None else argv[1:])


def _fixed_program_lines(tree: ast.AST) -> Set[int]:
    """Lines whose process calls only run what is fixed in the code; Bandit reports a call on its first line."""
    fixed = _FixedTexts(tree)
    verdicts: Dict[int, bool] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            call = _process_call(node, fixed)
            if call is not None:
                verdicts[node.lineno] = verdicts.get(node.lineno, True) and _runs_only_fixed_code(call, fixed)
    return {line for line, fixed in verdicts.items() if fixed}


_BANDIT_PASSWORD_RE = re.compile(r"^Possible hardcoded password: '(.*)'$", re.DOTALL)


def _named_strings(tree: ast.AST) -> Dict[str, Set[str]]:
    """
    The names each string literal of a module is given to: {text: names}. By assignment, with or
    without an annotation, as the key of a dict, as an argument or as the default of a parameter.
    """
    found: Dict[str, Set[str]] = {}

    def give(name: Optional[str], value: Optional[ast.AST]) -> None:
        if name and isinstance(value, ast.Constant) and isinstance(value.value, str):
            found.setdefault(value.value, set()).add(name)

    for node in ast.walk(tree):
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                give(_target_name(target), node.value)
        elif isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values):
                give(_literal_text(key), value)
        elif isinstance(node, ast.keyword):
            give(node.arg, node.value)
        elif isinstance(node, ast.arguments):
            positional = [*node.posonlyargs, *node.args]
            for arg, default in zip(reversed(positional), reversed(node.defaults)):
                give(arg.arg, default)
            for arg, kw_default in zip(node.kwonlyargs, node.kw_defaults):
                give(arg.arg, kw_default)
    return found


def _literal_text(node: Optional[ast.AST]) -> Optional[str]:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _target_name(target: ast.AST) -> Optional[str]:
    """The name an assignment gives its value to: a variable, an attribute or a literal key (config["token"])."""
    if isinstance(target, ast.Name):
        return target.id
    if isinstance(target, ast.Attribute):
        return target.attr
    return _literal_text(target.slice) if isinstance(target, ast.Subscript) else None


def _describes_rather_than_holds(issue_text: str, named_strings: Dict[str, Set[str]]) -> bool:
    """
    True when Bandit's "hardcoded password" is a description next to a credential-like name, as
    in '"HASS_TOKEN": "Home Assistant (smart home)"'. Every name the file gives that text to
    must agree, wherever it is, because Bandit reports a default value at the line of the 'def'.
    A password-like name keeps the finding, as the secret scan does: a passphrase has spaces.
    """
    found = _BANDIT_PASSWORD_RE.match(issue_text)
    if not found:
        return False
    value = found.group(1)
    names = named_strings.get(value, set())
    return bool(names) and all(looks_like_prose(value, name) for name in names)


def _names_used(tree: ast.AST) -> Iterator[Tuple[int, str]]:
    """
    (line, dotted name) of what the code uses, whether it is called or not: 'pickle.loads' in
    map(pickle.loads, rows). Annotations and isinstance() are left out: they only name types.
    """
    pending: List[ast.AST] = [tree]
    while pending:
        node = pending.pop()
        if isinstance(node, (ast.Name, ast.Attribute)) and attr_chain(node):
            if isinstance(node.ctx, ast.Load):
                yield node.lineno, attr_chain(node)
        elif isinstance(node, ast.Call) and attr_chain(node.func) in ("isinstance", "issubclass"):
            pending.extend(node.args[:1])
        else:
            for name, value in ast.iter_fields(node):
                if name not in ("annotation", "returns"):
                    pending.extend(v for v in (value if isinstance(value, list) else [value]) if isinstance(v, ast.AST))


def _element_tree_reads(tree: ast.AST, imports: ImportMap) -> Set[int]:
    """
    Lines where an ElementTree object reads a file: ElementTree(file=path), or a parse() method
    in a module that creates such objects. ElementTree(root), used to write one, reads nothing.
    """
    created: Set[int] = set()
    parsed: Set[int] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        chain = attr_chain(node.func)
        if imports.resolve(chain).startswith("xml.etree.") and chain.split(".")[-1] == "ElementTree":
            created.add(node.lineno)
            if len(node.args) > 1 or _has_keyword(node, "file"):
                parsed.add(node.lineno)
        elif isinstance(node.func, ast.Attribute) and node.func.attr == "parse" and imports.resolve(chain) == chain:
            parsed.add(node.lineno)
    return parsed if created else set()


def _unchecked_imports(tree: ast.AST, checked: Set[int]) -> Set[str]:
    """
    The import warnings (B403 to B409) that say something new: the file uses a function that
    reads data or starts a process, or passes the module itself around, outside of the checked
    lines, where Bandit has already reported a use.
    """
    imports = ImportMap.from_tree(tree)
    used = [(line, imports.resolve(chain)) for line, chain in _names_used(tree)
            if chain.split(".")[0] in imports.names or chain.split(".")[0] in imports.modules]
    unchecked: Set[str] = set()
    for code, modules in _BANDIT_IMPORTS.items():
        risky = {f"{module}.{name}" for module, names in modules.items() for name in names} | set(modules)
        if imports.star & set(modules) or any(name in risky and line not in checked for line, name in used):
            unchecked.add(code)
    if _element_tree_reads(tree, imports) - checked:
        unchecked.add("B405")
    return unchecked


class _Source:
    """
    What the filters need to know about a file mentioned in a Bandit report. When it does not
    parse, nothing is known and every result is kept.

    used_lines: where Bandit reports a use of pickle, subprocess or an XML parser.
    """

    def __init__(self, path: str, used_lines: Set[int]) -> None:
        self.fixed_program_lines: Set[int] = set()
        self.named_strings: Dict[str, Set[str]] = {}
        self.unchecked_imports: Set[str] = set(_BANDIT_IMPORTS)
        try:
            # In bytes, as Bandit does: the parser then finds out the encoding and splits the
            # lines, so that the numbers of both are the same.
            with open(path, "rb") as fh:
                content = fh.read()
            tree = ast.parse(content, filename=path)
            # A use silenced with "# nosec" has been reviewed: the import must not bring it back.
            lines = re.split(rb"\r\n|\r|\n", content)
            reviewed = {number for number, line in enumerate(lines, 1) if b"nosec" in line}
            self.fixed_program_lines = _fixed_program_lines(tree)
            self.named_strings = _named_strings(tree)
            self.unchecked_imports = _unchecked_imports(tree, used_lines | reviewed)
        except (OSError, SyntaxError, ValueError, RecursionError):
            pass


def _keeps_bandit_item(item: Dict[str, Any], path: str, source: _Source) -> bool:
    """Whether a Bandit result says something the rest of the analysis does not; see the sets above."""
    test_id = item.get("test_id")
    if is_test_file(path) and test_id in _BANDIT_SKIPPED_IN_TESTS:
        return False
    if test_id in _BANDIT_IMPORTS:
        return test_id in source.unchecked_imports
    if test_id in _BANDIT_PROCESS_WITHOUT_SHELL:
        return int(item.get("line_number") or 0) not in source.fixed_program_lines
    if test_id in _BANDIT_HARDCODED_PASSWORD:
        return not _describes_rather_than_holds(str(item.get("issue_text") or ""), source.named_strings)
    return True


def _run_bandit(command: List[str], chunk: List[str]) -> Optional[Dict[str, Any]]:
    """
    Bandit's JSON report for a chunk of files, or None when it could not be obtained: Bandit
    did not finish within 60 seconds, could not be started, or printed nothing or something
    other than a JSON object. Files in that chunk are then covered by the AST engine alone.

    The audited project is untrusted and is often the current directory, which `python -m` puts
    first on sys.path: a bandit.py, yaml.py or json.py of the project would run instead of the
    real module. Bandit therefore starts in an empty directory, with absolute paths. Isolated
    mode (-I) would do too, but it hides a Bandit installed with `pip install --user`.
    """
    try:
        with tempfile.TemporaryDirectory(prefix="agentes-bandit-") as empty_dir:
            # "--" ends option parsing so a path beginning with "-" is never read as a flag.
            proc = subprocess.run(
                [*command, "-f", "json", "-q", "--", *map(os.path.abspath, chunk)],
                capture_output=True,
                text=True,
                timeout=60,
                cwd=empty_dir,
            )
        raw = proc.stdout.strip()
        data = json.loads(raw) if raw else None
    except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _bandit_issues_by_file(data: Dict[str, Any], chunk: List[str]) -> Dict[str, List[Issue]]:
    """
    Group a Bandit report by file, keyed by each path exactly as the caller passed it. Bandit
    may spell paths differently, so they are matched by their real path. Every file in the
    chunk gets an entry, even with no findings, so that "no findings" can be told apart from
    "Bandit did not analyse this file".
    """
    real_to_orig = {os.path.realpath(fp): fp for fp in chunk}
    grouped: Dict[str, List[Issue]] = {fp: [] for fp in chunk}
    items: Dict[str, List[Dict[str, Any]]] = {}
    for item in data.get("results", []):
        fname = item.get("filename")
        orig_fp = real_to_orig.get(os.path.realpath(fname)) if fname else None
        if orig_fp is not None:
            items.setdefault(orig_fp, []).append(item)
    for path, results in items.items():
        source = _Source(path, {int(r.get("line_number") or 0) for r in results if r.get("test_id") in _BANDIT_USES})
        grouped[path] = [StaticCodeAnalyzer._bandit_item_to_issue(r) for r in results
                         if _keeps_bandit_item(r, path, source)]
    return grouped


class StaticCodeAnalyzer:
    """
    Static analysis front end: runs Bandit when it is installed and always runs the AST engine.
    Also exports findings as SARIF 2.1.0.
    """

    _SEVERITY_MAP = {
        "HIGH": "HIGH",
        "MEDIUM": "MEDIUM",
        "LOW": "LOW",
        "UNDEFINED": "LOW",
    }

    @staticmethod
    def _bandit_item_to_issue(item: dict) -> Tuple[int, str, str]:
        sev = StaticCodeAnalyzer._SEVERITY_MAP.get(str(item.get("issue_severity", "LOW")).upper(), "MEDIUM")
        # Bandit reports severity and confidence separately; HIGH severity with HIGH confidence
        # is promoted to CRITICAL so it sorts above the merely likely issues.
        if str(item.get("issue_confidence", "")).upper() == "HIGH" and sev == "HIGH":
            sev = "CRITICAL"
        line = int(item.get("line_number") or 0)
        text = item.get("issue_text") or item.get("test_name") or "Bandit finding"
        return (line, sev, f"[bandit] {text}")

    @staticmethod
    def bandit_command() -> Optional[List[str]]:
        """
        Command line that runs Bandit, or None when it is not installed.

        The interpreter running agentes is tried first (`python -m bandit`), so Bandit is found
        even when its virtual environment is not activated (pipx, an absolute path, CI running
        `python -m agentes`). The PATH is searched next.
        """
        if importlib.util.find_spec("bandit") is not None:
            return [sys.executable, "-m", "bandit"]
        exe = shutil.which("bandit")
        return [exe] if exe else None

    @staticmethod
    def _analyze_batch_with_bandit(
        filepaths: List[str],
        chunk_size: int = 100,
    ) -> Optional[Dict[str, List[Tuple[int, str, str]]]]:
        """
        Bandit findings per file, running one subprocess per chunk of chunk_size files. A chunk
        Bandit fails on is left out of the result, so its files fall back to the AST engine.
        Returns None when Bandit is not installed or failed on every chunk.
        """
        command = StaticCodeAnalyzer.bandit_command()
        if not command or not filepaths:
            return None
        grouped: Dict[str, List[Tuple[int, str, str]]] = {}
        any_chunk_ok = False
        for start in range(0, len(filepaths), chunk_size):
            chunk = filepaths[start:start + chunk_size]
            data = _run_bandit(command, chunk)
            if data is None:
                continue
            any_chunk_ok = True
            grouped.update(_bandit_issues_by_file(data, chunk))
        return grouped if any_chunk_ok else None

    @staticmethod
    def _analyze_with_bandit(filepath: str) -> Optional[List[Tuple[int, str, str]]]:
        batch = StaticCodeAnalyzer._analyze_batch_with_bandit([filepath])
        if batch is None:
            return None
        return batch.get(filepath)

    @staticmethod
    def _merge_issues(
        bandit_issues: Optional[List[Tuple[int, str, str]]],
        ast_issues: List[Tuple[int, str, str]],
    ) -> List[Tuple[int, str, str]]:
        if bandit_issues is None:
            return ast_issues
        merged = list(bandit_issues)
        seen = {(ln, msg) for ln, _, msg in bandit_issues}
        for item in ast_issues:
            key = (item[0], item[2])
            if key not in seen:
                merged.append(item)
                seen.add(key)
        return merged

    @staticmethod
    def _analyze_with_ast(filepath: str) -> List[Tuple[int, str, str]]:
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                code_content = f.read()
            tree = ast.parse(code_content, filename=filepath)
            checker = CodeQualityChecker(filepath)
            checker.visit(tree)
            return checker.issues
        except SyntaxError as e:
            return [(e.lineno or 0, "HIGH", f"Syntax error: {e.msg}")]
        except Exception as e:
            return [(0, "ERROR", f"Error during analysis: {str(e)}")]

    @staticmethod
    def analyze_python_files(
        filepaths: List[str],
        *,
        prefer_bandit: bool = True,
    ) -> Dict[str, List[Tuple[int, str, str]]]:
        """
        Analyse several Python files in one batch: one Bandit subprocess per chunk plus the AST
        engine on every file. Maps each path to its merged findings.
        """
        existing = [fp for fp in filepaths if os.path.exists(fp)]
        batch_map = (
            StaticCodeAnalyzer._analyze_batch_with_bandit(existing)
            if (prefer_bandit and existing) else None
        )
        results: Dict[str, List[Tuple[int, str, str]]] = {}
        for fp in filepaths:
            if not os.path.exists(fp):
                results[fp] = [(0, "ERROR", f"File {fp} does not exist.")]
                continue
            b_issues = batch_map.get(fp) if batch_map is not None else None
            ast_issues = StaticCodeAnalyzer._analyze_with_ast(fp)
            results[fp] = StaticCodeAnalyzer._merge_issues(b_issues, ast_issues)
        return results

    @staticmethod
    def analyze_python_file(filepath: str, *, prefer_bandit: bool = True) -> List[Tuple[int, str, str]]:
        """
        Analyse a single Python file with Bandit (when available) and the AST engine.
        """
        return StaticCodeAnalyzer.analyze_python_files([filepath], prefer_bandit=prefer_bandit)[filepath]

    @staticmethod
    def export_to_sarif(filepath: str, issues: List[Tuple[int, str, str]], output_sarif_path: str) -> str:
        """
        Write the findings as a SARIF 2.1.0 log that GitHub Code Scanning can ingest.
        """
        from ..common.reporting import findings_to_sarif

        abs_file = os.path.abspath(filepath)
        findings = [
            {
                "file": abs_file,
                "line": line,
                "level": level,
                "message": desc,
                "rule_id": f"SAST-{level}",
            }
            for line, level, desc in issues
        ]
        return findings_to_sarif(
            "DefensiveCodeQualityChecker",
            findings,
            output_sarif_path,
            base_dir=os.path.dirname(abs_file),
        )
