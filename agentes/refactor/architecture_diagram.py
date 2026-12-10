import ast
from typing import List, Optional, Tuple


def _base_name(node: ast.expr) -> Optional[str]:
    """
    The class a base expression names, as Mermaid can show it: 'ABC' for 'abc.ABC' (a dot is
    not valid in a Mermaid class name) and 'BaseRepo' for 'BaseRepo[User]'. None for a base
    computed at runtime, such as 'namedtuple("P", "x y")'.
    """
    if isinstance(node, ast.Subscript):
        node = node.value
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


class ArchitectureDiagramGenerator:
    """Builds Mermaid.js class diagrams from Python source, without importing it."""

    @staticmethod
    def generate_mermaid_diagram(filepath: str) -> str:
        """
        Mermaid class diagram for the classes in a Python file, with their methods and
        inheritance. Errors come back as a Mermaid comment (%% ... %%), so the result is always
        valid Mermaid.
        """
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                content = f.read()
            tree = ast.parse(content, filename=filepath)
        except FileNotFoundError:
            return "%% File not found %%"
        except (IsADirectoryError, PermissionError, OSError, SyntaxError, UnicodeDecodeError, ValueError, TypeError, RecursionError) as e:
            return f"%% Could not generate the diagram: {e} %%"

        classes_info: List[Tuple[str, List[str], List[str]]] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                class_name = node.name
                bases = [name for name in map(_base_name, node.bases) if name]
                methods = [m.name for m in node.body if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef))]
                classes_info.append((class_name, bases, methods))

        mermaid_lines = ["classDiagram"]
        for name, bases, methods in classes_info:
            mermaid_lines.append(f"    class {name} {{")
            # Show at most five methods per class so large classes do not swamp the diagram.
            for m in methods[:5]:
                mermaid_lines.append(f"        +{m}()")
            mermaid_lines.append("    }")
            if len(methods) > 5:
                mermaid_lines.append(f"    %% +{len(methods) - 5} more methods in {name}")

            for b in bases:
                mermaid_lines.append(f"    {b} <|-- {name}")

        return "\n".join(mermaid_lines)
