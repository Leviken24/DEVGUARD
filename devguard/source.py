"""Find, read and replace one function in a Python file."""
import ast
import difflib
import re


class PatchError(ValueError):
    """The AI's answer cannot be used as a safe, minimal patch."""


def _functions(tree):
    return [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]


def _start(node):
    return min([node.lineno] + [d.lineno for d in node.decorator_list])


def function_at(source, line):
    """Name of the innermost function containing the line, or None."""
    hits = [n for n in _functions(ast.parse(source)) if _start(n) <= line <= n.end_lineno]
    return min(hits, key=lambda n: n.end_lineno - _start(n)).name if hits else None


def _find(source, name):
    hits = [n for n in _functions(ast.parse(source)) if n.name == name]
    if len(hits) != 1:
        raise PatchError(f"expected exactly one function called {name}, found {len(hits)}")
    return hits[0]


def function_source(source, name):
    node = _find(source, name)
    # split("\n") rather than splitlines(): ast only counts real newlines.
    return "\n".join(source.split("\n")[_start(node) - 1 : node.end_lineno])


def context(source, name):
    """Imports and simple top-level constants, so the AI knows what is available."""
    keep = (ast.Import, ast.ImportFrom, ast.Assign)
    parts = [ast.get_source_segment(source, n) for n in ast.parse(source).body if isinstance(n, keep)]
    return "\n".join(parts)[:4000]


def _signature(node):
    return (type(node), node.name, ast.dump(node.args), [ast.dump(d) for d in node.decorator_list])


def replace_function(source, name, new_code, imports=()):
    """Swap in a new body. Anything beyond that function and plain imports is refused."""
    old = _find(source, name)
    new_code = re.sub(r"^\s*```(?:python)?\s*\n|\n\s*```\s*$", "", new_code).strip("\n")
    if old.col_offset:
        raise PatchError("nested functions and methods are not patched automatically")
    try:
        body = ast.parse(new_code).body
    except (SyntaxError, ValueError) as exc:
        raise PatchError(f"the proposed code is not valid Python: {exc}") from exc
    if len(body) != 1 or not isinstance(body[0], (ast.FunctionDef, ast.AsyncFunctionDef)):
        raise PatchError("the proposed code must be exactly one function")
    if _signature(body[0]) != _signature(old):
        raise PatchError("the fix changed the function's name, arguments or decorators")

    lines = source.split("\n")
    lines[_start(old) - 1 : old.end_lineno] = new_code.split("\n")

    existing = {ast.dump(n) for n in ast.parse(source).body}
    extra = []
    for item in imports:
        try:
            nodes = ast.parse(item.strip()).body
        except (SyntaxError, ValueError) as exc:
            raise PatchError(f"invalid import: {item!r}") from exc
        for node in nodes:
            if not isinstance(node, (ast.Import, ast.ImportFrom)):
                raise PatchError(f"not an import: {item!r}")
            if ast.dump(node) not in existing and ast.unparse(node) not in extra:
                extra.append(ast.unparse(node))
    if extra:
        tops = [n for n in ast.parse(source).body if isinstance(n, (ast.Import, ast.ImportFrom))]
        if any(_start(old) <= n.lineno for n in tops):
            raise PatchError("imports appear after the function, so this file needs a manual fix")
        doc = ast.parse(source).body[0]
        is_doc = isinstance(doc, ast.Expr) and isinstance(doc.value, ast.Constant)
        at = tops[-1].end_lineno if tops else (doc.end_lineno if is_doc else 0)
        lines[at:at] = extra

    result = "\n".join(lines)
    ast.parse(result)
    if result == source:
        raise PatchError("the fix did not change anything")
    return result


def diff(before, after, path):
    return "\n".join(difflib.unified_diff(
        before.splitlines(), after.splitlines(), f"a/{path}", f"b/{path}", lineterm=""))
