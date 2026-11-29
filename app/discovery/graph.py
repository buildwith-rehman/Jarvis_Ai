"""Static import graph extraction for bounded Python source files."""

from __future__ import annotations

import ast


def top_level_imports(source: str) -> list[str]:
    """Return sorted unique top-level module names from parseable Python."""
    tree = ast.parse(source)
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name.split(".", 1)[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            modules.add(node.module.split(".", 1)[0])
    return sorted(modules)
