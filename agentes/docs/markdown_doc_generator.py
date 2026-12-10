import ast
import os
from typing import List


def _signature(args: ast.arguments) -> str:
    """
    The parameter names of a function as Python writes them, without annotations or defaults:
    'a, /, b, *args, c, **kwargs', with a bare '*' before keyword-only parameters.
    """
    names: List[str] = [a.arg for a in args.posonlyargs]
    if args.posonlyargs:
        names.append("/")
    names += [a.arg for a in args.args]
    if args.vararg:
        names.append("*" + args.vararg.arg)
    elif args.kwonlyargs:
        names.append("*")
    names += [a.arg for a in args.kwonlyargs]
    if args.kwarg:
        names.append("**" + args.kwarg.arg)
    return ", ".join(names)


def _quoted(text: str) -> str:
    """text as a Markdown blockquote: every line marked, so later paragraphs stay inside it."""
    return "\n".join(f"> {line}" if line else ">" for line in text.splitlines())


def _list_item(head: str, text: str) -> str:
    """A list item with text after head. Later lines are indented so they stay in the item."""
    first, *rest = text.splitlines() or [""]
    return "\n".join([f"- {head}: {first}"] + [f"  {line}" if line else "" for line in rest])


class MarkdownDocGenerator:
    """
    Builds a Markdown reference manual from a Python module's docstrings, without importing it.
    """

    @staticmethod
    def generate_module_docs(source_filepath: str, output_filepath: str) -> str:
        """
        Write a Markdown reference for the classes, methods and top-level functions of a
        Python file. Returns the output path, or "" when the source file does not exist.
        """
        if not os.path.exists(source_filepath):
            return ""

        with open(source_filepath, "r", encoding="utf-8") as f:
            content = f.read()

        filename = os.path.basename(source_filepath)
        tree = ast.parse(content, filename=source_filepath)
        module_doc = ast.get_docstring(tree) or "No module documentation."

        lines = [
            f"# Technical Documentation: `{filename}`",
            "",
            "## Overview",
            module_doc,
            "",
            "## Classes and Methods",
        ]

        classes_found = False
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                classes_found = True
                c_doc = ast.get_docstring(node) or "No description."
                lines.append(f"### Class `class {node.name}`")
                lines.append(_quoted(c_doc))
                lines.append("")
                lines.append("#### Methods:")
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        m_doc = ast.get_docstring(item) or "No docstring."
                        lines.append(_list_item(f"**`{item.name}({_signature(item.args)})`**", m_doc))
                lines.append("")

        if not classes_found:
            lines.append("*No classes found in this file.*")

        lines.extend([
            "## Module-Level Functions",
        ])

        funcs_found = False
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                funcs_found = True
                f_doc = ast.get_docstring(node) or "No docstring."
                lines.append(_list_item(f"**`{node.name}({_signature(node.args)})`**", f_doc))

        if not funcs_found:
            lines.append("*No module-level functions found.*")

        doc_str = "\n".join(lines)
        os.makedirs(os.path.dirname(os.path.abspath(output_filepath)), exist_ok=True)
        with open(output_filepath, "w", encoding="utf-8") as f:
            f.write(doc_str)

        return output_filepath
