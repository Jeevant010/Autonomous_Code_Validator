"""Deterministic mutations of a known-good fix, for verifier stress testing.

The gate tells us whether a candidate patch survives the evidence. This module
asks a different question: if we take a known-good real fix and make small,
semantically meaningful edits to the lines that the fix changed, does the
evidence still reject the resulting patch?

A surviving mutant is not automatically a vulnerability. It is a concrete
candidate for an evidence gap: the gate accepted a patch that changed a
security-relevant line, and a human should inspect whether the change is
equivalent, harmless, or an uncovered regression.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import re
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Mutation:
    """One syntactically valid edited version of a fixed source file."""

    path: str
    line: int
    operator: str
    description: str
    source: str
    sha256: str


_FLIP_COMPARE: dict[type[ast.cmpop], type[ast.cmpop]] = {
    ast.Eq: ast.NotEq,
    ast.NotEq: ast.Eq,
    ast.Lt: ast.LtE,
    ast.LtE: ast.Lt,
    ast.Gt: ast.GtE,
    ast.GtE: ast.Gt,
    ast.In: ast.NotIn,
    ast.NotIn: ast.In,
    ast.Is: ast.IsNot,
    ast.IsNot: ast.Is,
}

_FLIP_BOOL: dict[type[ast.boolop], type[ast.boolop]] = {
    ast.And: ast.Or,
    ast.Or: ast.And,
}


def changed_new_lines(diff: str) -> dict[str, set[int]]:
    """Return added/changed new-file line numbers per path from a unified diff."""

    changed: dict[str, set[int]] = {}
    current: str | None = None
    new_line = 0
    for raw in diff.splitlines():
        if raw.startswith("+++ b/"):
            current = raw[6:].split("\t", 1)[0]
            changed.setdefault(current, set())
            continue
        if raw.startswith("+++ "):
            current = None
            continue
        if current is None:
            continue
        match = re.match(r"@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@", raw)
        if match:
            new_line = int(match.group(1))
            continue
        if raw.startswith("+"):
            changed[current].add(new_line)
            new_line += 1
        elif raw.startswith("-"):
            continue
        elif raw.startswith(" "):
            new_line += 1
    return changed


def _candidate_nodes(tree: ast.AST, changed: set[int]) -> list[tuple[int, str]]:
    candidates: list[tuple[int, str]] = []
    for position, node in enumerate(ast.walk(tree)):
        line = getattr(node, "lineno", 0)
        if line not in changed:
            continue
        if isinstance(node, ast.Compare) and len(node.ops) == 1:
            if type(node.ops[0]) in _FLIP_COMPARE:
                candidates.append((position, "compare"))
        elif isinstance(node, ast.BoolOp):
            if type(node.op) in _FLIP_BOOL:
                candidates.append((position, "boolop"))
        elif isinstance(node, ast.If):
            candidates.append((position, "if"))
        elif isinstance(node, ast.For):
            candidates.append((position, "for"))
        elif isinstance(node, ast.Return) and node.value is not None:
            candidates.append((position, "return"))
        elif isinstance(node, ast.Constant) and isinstance(node.value, bool):
            candidates.append((position, "bool"))
    return candidates


def _apply(node: ast.AST, kind: str) -> tuple[str, str]:
    if kind == "compare" and isinstance(node, ast.Compare):
        old = type(node.ops[0]).__name__
        node.ops[0] = _FLIP_COMPARE[type(node.ops[0])]()
        return f"flip_compare:{old}->{type(node.ops[0]).__name__}", (
            f"flip comparison operator {old} -> {type(node.ops[0]).__name__}"
        )
    if kind == "boolop" and isinstance(node, ast.BoolOp):
        old = type(node.op).__name__
        node.op = _FLIP_BOOL[type(node.op)]()
        return f"flip_bool:{old}->{type(node.op).__name__}", (
            f"flip boolean operator {old} -> {type(node.op).__name__}"
        )
    if kind == "if" and isinstance(node, ast.If):
        old = ast.unparse(node.test)
        node.test = ast.Constant(value=True)
        return "force_if_true", f"replace condition ({old[:60]}) with True"
    if kind == "for" and isinstance(node, ast.For):
        old = ast.unparse(node.iter)
        node.iter = ast.List(elts=[], ctx=ast.Load())
        return "empty_for_iterable", f"replace loop iterable ({old[:60]}) with []"
    if kind == "return" and isinstance(node, ast.Return):
        old = ast.unparse(node.value) if node.value is not None else ""
        node.value = ast.Constant(value=None)
        return "return_none", f"replace return value ({old[:60]}) with None"
    if kind == "bool" and isinstance(node, ast.Constant):
        node.value = not bool(node.value)
        return "flip_bool_constant", f"flip boolean constant to {node.value}"
    raise ValueError(f"unsupported mutation kind: {kind}")


def mutate_fixed_file(path: Path, relative: str, changed: set[int]) -> list[Mutation]:
    """Generate deterministic mutations on changed lines of a fixed file."""

    original = path.read_text(encoding="utf-8")
    try:
        tree = ast.parse(original, filename=relative)
    except SyntaxError:
        return []

    candidates = _candidate_nodes(tree, changed)
    mutations: list[Mutation] = []
    seen: set[str] = set()
    for position, kind in candidates:
        cloned = copy.deepcopy(tree)
        nodes = list(ast.walk(cloned))
        if position >= len(nodes):
            continue
        node = nodes[position]
        line = getattr(node, "lineno", 0)
        try:
            operator, description = _apply(node, kind)
            source = ast.unparse(cloned).rstrip() + "\n"
        except (ValueError, TypeError, AttributeError):
            continue
        digest = hashlib.sha256(source.encode("utf-8")).hexdigest()
        if digest in seen or source == original:
            continue
        seen.add(digest)
        mutations.append(
            Mutation(
                path=relative,
                line=line,
                operator=operator,
                description=description,
                source=source,
                sha256=digest,
            )
        )
    return mutations
