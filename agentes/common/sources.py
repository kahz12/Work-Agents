"""What kind of source file a path is, judged by the conventions the tools around it use."""
from __future__ import annotations


def is_test_file(path: str) -> bool:
    """
    A pytest or unittest file: test_*.py, *_test.py or conftest.py. Only the base name counts:
    a module under a directory called tests/ is not a test by that alone.
    """
    name = path.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return name == "conftest.py" or (
        name.endswith(".py") and (name.startswith("test_") or name.endswith("_test.py"))
    )
