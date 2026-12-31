"""Find, read and replace one function in a Python file."""
import ast
import builtins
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
        # Small models like to repeat the whole file. Only the function and its imports are used.
        body = ast.parse(new_code).body
        wanted = [n for n in body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == name]
        harmless = (ast.Import, ast.ImportFrom, ast.Assign, ast.AnnAssign)
        if len(wanted) == 1 and all(isinstance(n, harmless) for n in body if n is not wanted[0]):
            imports = [*imports, *(ast.unparse(n) for n in body if isinstance(n, (ast.Import, ast.ImportFrom)))]
            new_code = "\n".join(new_code.split("\n")[_start(wanted[0]) - 1 : wanted[0].end_lineno])
            body = ast.parse(new_code).body
    except (SyntaxError, ValueError) as exc:
        raise PatchError(f"the proposed code is not valid Python: {exc}") from exc
    if len(body) != 1 or not isinstance(body[0], (ast.FunctionDef, ast.AsyncFunctionDef)):
        raise PatchError("the proposed code must be exactly one function")
    if _signature(body[0]) != _signature(old):
        raise PatchError("the fix changed the function's name, arguments or decorators")

    if ast.dump(body[0]) == ast.dump(old):  # new imports or quotes alone fix nothing
        raise PatchError("the fix did not change anything")
    mistake = _common_mistake(body[0])
    ignored = _inputs(old, used=True) & _inputs(body[0], used=False)
    if ignored:
        raise PatchError(f"{', '.join(sorted(ignored))} is read from the request but no longer used, so the feature is lost")
    if mistake and mistake != _common_mistake(old):
        raise PatchError(mistake)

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
    missing = [n for n in _undefined(result, name) if n not in _undefined(source, name)]
    if missing and all(n in WELL_KNOWN for n in missing):  # a forgotten import is easy to add
        return replace_function(source, name, new_code, [*imports, *(WELL_KNOWN[n] for n in missing)])
    if missing:
        raise PatchError(f"{', '.join(missing)} is used but not defined or imported")
    if result == source:
        raise PatchError("the fix did not change anything")
    return result


WELL_KNOWN = {"abort": "from flask import abort", "session": "from flask import session", "g": "from flask import g",
              "escape": "from markupsafe import escape", "Path": "from pathlib import Path",
              "current_user": "from flask_login import current_user", "shlex": "import shlex", "ast": "import ast",
              "json": "import json", "subprocess": "import subprocess", "os": "import os"}


def _inputs(node, used):
    """Variables filled from the request that the function uses later, or never uses."""
    filled = {t.id for n in ast.walk(node) if isinstance(n, ast.Assign) and "request" in ast.unparse(n.value)
              for t in n.targets if isinstance(t, ast.Name)}
    loaded = {n.id for n in ast.walk(node) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}
    return filled & loaded if used else filled - loaded


def _common_mistake(node):
    """Fixes that look right but cannot work. Saying so at once is cheaper than testing them."""
    inside_f = {id(part) for n in ast.walk(node) if isinstance(n, ast.JoinedStr) for part in ast.walk(n)}
    names = {n.id for n in ast.walk(node) if isinstance(n, ast.Name)} | {a.arg for a in node.args.args}
    for n in ast.walk(node):
        if isinstance(n, ast.Call) and getattr(n.func, "attr", getattr(n.func, "id", "")) == "literal_eval" \
                and n.args and isinstance(n.args[0], (ast.BinOp, ast.JoinedStr)):
            return "literal_eval cannot calculate. Convert each input with float() or int(), then calculate in Python"
        if isinstance(n, ast.List) and any(isinstance(e, ast.Constant) and e.value in ("|", ">", "<", "&&", ";") for e in n.elts):
            return ('a list of arguments has no shell, so "|" is passed on as plain text. '
                    "Keep the command as one string and wrap each input in shlex.quote(), or do that step in Python")
        if not (isinstance(n, ast.Constant) and isinstance(n.value, str)):
            continue
        if re.search(r"(?i)\b(ORDER|GROUP) BY\s+[\w., ]*(\?|%s|:\w)", n.value):
            return ("a bound value after ORDER BY or GROUP BY is a constant, so nothing is sorted. "
                    "Check the column name or the direction against a fixed set instead")
        if re.search(r"(?i)\bIN\s*\(\s*(\?|%s)\s*\)", n.value):
            return 'IN (?) takes one value only. Use ",".join("?" * len(values)) to make one "?" for each value'
        field = re.search(r"(?<!\{)\{(\w+)\}(?!\})", n.value)
        if field and field[1] in names and id(n) not in inside_f and ".format" not in ast.unparse(node) \
                and re.search(r"(?i)\b(SELECT|INSERT|UPDATE|DELETE)\b", n.value):
            return f'the query contains {{{field[1]}}} but has no f in front of the quotes'
    return None


def _undefined(source, name):
    """Names the function uses that exist nowhere, such as a forgotten import."""
    tree = ast.parse(source)
    known = set(dir(builtins)) | {"__file__", "__name__"}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and any(a.name == "*" for a in node.names):
            return []  # anything could be defined
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            known |= {(a.asname or a.name).split(".")[0] for a in node.names}
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            known.add(node.name)
        elif isinstance(node, ast.arg):
            known.add(node.arg)
        elif isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
            known.add(node.id)
        elif isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and node.name:
            known.add(node.name)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            known.add(node.rest)
    used = [n.id for n in ast.walk(_find(source, name)) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)]
    return sorted(set(used) - known)


def diff(before, after, path):
    return "\n".join(difflib.unified_diff(
        before.splitlines(), after.splitlines(), f"a/{path}", f"b/{path}", lineterm=""))
