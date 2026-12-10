"""What an `except` handler does with the error, shared by the static analyser and the SOLID audit."""
import ast
from typing import List, Optional

# Builtins that, called with no arguments, build an empty value.
_EMPTY_CONSTRUCTORS = frozenset({"dict", "list", "set", "tuple", "frozenset", "str", "bytes"})


def _is_empty_value(value: ast.expr) -> bool:
    if isinstance(value, ast.Constant):
        return value.value is None or (isinstance(value.value, (str, bytes)) and not value.value)
    if isinstance(value, ast.Dict):
        return not value.keys
    if isinstance(value, (ast.List, ast.Tuple)):
        return not value.elts
    return (
        isinstance(value, ast.Call)
        and isinstance(value.func, ast.Name)
        and value.func.id in _EMPTY_CONSTRUCTORS
        and not value.args
        and not value.keywords
    )


def silent_return(body: List[ast.stmt]) -> Optional[str]:
    """
    The returned value (as ast.unparse writes it) when the handler does nothing but return None
    or an empty value ({}, [], (), "", dict()...): the caller gets a result it cannot tell from a
    real empty one, and the error is gone. None when the handler does anything else.
    """
    if len(body) != 1 or not isinstance(body[0], ast.Return):
        return None
    value = body[0].value
    if value is None:
        return "None"
    return ast.unparse(value) if _is_empty_value(value) else None
