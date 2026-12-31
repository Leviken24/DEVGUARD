"""Run Semgrep and Bandit, and merge their results into one list."""
import ast
import json
import os
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .source import function_at

RULES = Path(__file__).parent / "rules" / "python.yml"
CWE = {"sql-injection": "CWE-89", "command-injection": "CWE-78", "path-traversal": "CWE-22",
       "cross-site-scripting": "CWE-79", "code-injection": "CWE-94", "unsafe-deserialization": "CWE-502",
       "broken-access-control": "CWE-639"}
BANDIT = {"B608": "sql-injection", "B602": "command-injection", "B605": "command-injection"}


@dataclass
class Finding:
    path: str
    line: int
    function: str | None
    category: str
    cwe: str
    message: str
    tools: list = field(default_factory=list)

    @property
    def id(self):
        return f"{self.path}:{self.function or self.line}:{self.category}"

    def to_dict(self):
        return {"id": self.id, **asdict(self)}


class ScanError(RuntimeError):
    pass


def _run(command, cwd):
    env = {**os.environ, "SEMGREP_SEND_METRICS": "off", "PYTHONUTF8": "1"}
    env["PATH"] = str(Path(sys.executable).parent) + os.pathsep + env.get("PATH", "")
    done = subprocess.run(command, cwd=cwd, env=env, capture_output=True, text=True, timeout=600)
    try:
        return json.loads(done.stdout)
    except ValueError as exc:
        raise ScanError(f"{command[0]} failed: {done.stderr[-1500:]}") from exc


def python_files(root, wanted=None):
    """Python files inside root. Links pointing outside it are ignored."""
    root = Path(root).resolve()
    skip = {".git", ".venv", "venv", "node_modules", "build", "__pycache__"}
    candidates = [root / w for w in wanted] if wanted is not None else root.rglob("*.py")
    files = []
    for path in candidates:
        real = path.resolve()
        if path.suffix == ".py" and real.is_file() and not path.is_symlink() \
                and real.is_relative_to(root) and not skip & set(real.relative_to(root).parts):
            files.append(real.relative_to(root).as_posix())
    return sorted(set(files))


def without_slices(source):
    """The same code with x[1:5] written as x[_], line for line.

    Semgrep loses track of request data when it is sliced. Only Semgrep sees this copy.
    """
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return source
    lines = [line.encode() for line in source.splitlines(keepends=True)]
    starts = [0]
    for line in lines:
        starts.append(starts[-1] + len(line))
    data = b"".join(lines)
    cuts = [(starts[n.lineno - 1] + n.col_offset, starts[n.end_lineno - 1] + n.end_col_offset)
            for n in ast.walk(tree) if isinstance(n, ast.Slice)]
    # From the end, so earlier positions stay valid. A slice inside another one is already gone.
    limit = len(data) + 1
    for start, end in sorted(cuts, key=lambda c: (c[0], -c[1]), reverse=True):
        outer = any(s <= start and end <= e and (s, e) != (start, end) for s, e in cuts)
        if outer or end > limit:
            continue
        data = data[:start] + b"_" + b"\n" * data[start:end].count(b"\n") + data[end:]
        limit = start
    return data.decode()


def scan(root, files):
    if not files:
        return []
    root = Path(root).resolve()
    with ThreadPoolExecutor(2) as pool:
        semgrep, bandit = pool.submit(_semgrep, root, files), pool.submit(_bandit, root, files)
        return merge(root, semgrep.result() + bandit.result())


def _semgrep(root, files):
    # Suppression comments are ignored: a pull request must not be able to hide its own bug.
    with tempfile.TemporaryDirectory() as copy:
        for name in files:
            target = Path(copy) / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(without_slices((root / name).read_text(encoding="utf-8", errors="replace")),
                              encoding="utf-8")
        semgrep = _run(["semgrep", "scan", "--config", str(RULES), "--json", "--metrics", "off",
                        "--disable-version-check", "--disable-nosem", "--no-git-ignore", "--",
                        *files], copy)
    if semgrep.get("errors") and not semgrep.get("paths", {}).get("scanned"):
        raise ScanError(f"semgrep scanned nothing: {str(semgrep['errors'])[:800]}")
    return [(hit["path"], hit["start"]["line"], hit["check_id"].split(".")[-1], hit["extra"]["message"], "semgrep")
            for hit in semgrep["results"]]


def _bandit(root, files):
    bandit = _run([sys.executable, "-m", "bandit", "-q", "--ignore-nosec", "-f", "json",
                   *["./" + f for f in files]], root)
    return [(hit["filename"], hit["line_number"], BANDIT[hit["test_id"]], hit["issue_text"], "bandit")
            for hit in bandit["results"] if hit["test_id"] in BANDIT]


def merge(root, raw):
    """One entry per function and bug type, however many tools or lines reported it."""
    merged, sources = {}, {}
    for path, line, category, message, tool in sorted(raw, key=lambda r: (r[0].lstrip("./"), r[1], r[4])):
        path = Path(path).as_posix().removeprefix("./")
        if path not in sources:
            sources[path] = (Path(root) / path).read_text(encoding="utf-8")
        finding = Finding(path, line, function_at(sources[path], line), category, CWE[category], message)
        finding = merged.setdefault(finding.id, finding)
        if tool not in finding.tools:
            finding.tools.append(tool)
    return sorted(merged.values(), key=lambda f: (f.path, f.line))
