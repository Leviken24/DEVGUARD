"""Run Semgrep and Bandit, and merge their results into one list."""
import json
import os
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .source import function_at

RULES = Path(__file__).parent / "rules" / "python.yml"
CWE = {"sql-injection": "CWE-89", "command-injection": "CWE-78", "path-traversal": "CWE-22"}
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


def scan(root, files):
    if not files:
        return []
    root = Path(root).resolve()
    raw = []
    # Suppression comments are ignored: a pull request must not be able to hide its own bug.
    semgrep = _run(["semgrep", "scan", "--config", str(RULES), "--json", "--metrics", "off",
                    "--disable-version-check", "--disable-nosem", "--no-git-ignore", "--",
                    *files], root)
    if semgrep.get("errors") and not semgrep.get("paths", {}).get("scanned"):
        raise ScanError(f"semgrep scanned nothing: {str(semgrep['errors'])[:800]}")
    for hit in semgrep["results"]:
        raw.append((hit["path"], hit["start"]["line"], hit["check_id"].split(".")[-1],
                    hit["extra"]["message"], "semgrep"))
    bandit = _run([sys.executable, "-m", "bandit", "-q", "--ignore-nosec", "-f", "json",
                   *["./" + f for f in files]], root)
    for hit in bandit["results"]:
        if hit["test_id"] in BANDIT:
            raw.append((hit["filename"], hit["line_number"], BANDIT[hit["test_id"]],
                        hit["issue_text"], "bandit"))
    return merge(root, raw)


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
