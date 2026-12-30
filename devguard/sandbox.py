"""Run the repository's own code: its tests, and our attacks on it. In CI this gets no secrets."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

IGNORE = shutil.ignore_patterns(".git", ".venv", "venv", "node_modules", "__pycache__",
                                ".devguard_cache", ".pytest_cache", "out")


def load_config(root):
    path = Path(root) / ".devguard.toml"
    return tomllib.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def copy_repo(root, folder):
    copy = Path(folder) / "repo"
    shutil.copytree(root, copy, ignore=IGNORE, symlinks=True)
    return copy


def run(command, cwd, function="", timeout=180, python=None, **extra):
    """Exit code of a command run with a clean environment, or None on timeout."""
    command = [part.replace("{function}", function) for part in command]
    if command[0] == "python":
        command[0] = python or os.environ.get("DEVGUARD_PYTHON") or sys.executable
    env = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "TEMP", "TMP", "LANG") if k in os.environ}
    env.update(PYTHONDONTWRITEBYTECODE="1", HOME=str(cwd), **extra)
    try:
        return subprocess.run(command, cwd=cwd, env=env, capture_output=True, timeout=timeout,
                              stdin=subprocess.DEVNULL).returncode
    except subprocess.TimeoutExpired:
        return None


def attack(root, config, targets=(), files=()):
    """Results of devguard.attack, which runs in its own processes on copies of the repository."""
    settings = config.get("attack", {})
    if settings.get("enabled") is False or not (targets or files):
        return []
    workers = min(4, os.cpu_count() or 1) if files or len(targets) > 1 else 1
    with ThreadPoolExecutor(workers) as pool:
        parts = pool.map(lambda number: _attack(root, settings, targets, files, (number, workers)), range(workers))
        # If the app does not start, every process says so.
        return list({(r["path"], r["function"], r["category"]): r for part in parts for r in part}.values())


def _attack(root, settings, targets, files, share):
    with tempfile.TemporaryDirectory() as tmp:
        copy, job, out = copy_repo(root, tmp), Path(tmp) / "job.json", Path(tmp) / "results.json"
        job.write_text(json.dumps({"targets": list(targets), "files": list(files), "share": share,
                                   "app": settings.get("app"), "login": settings.get("login")}), encoding="utf-8")
        # Only this package, because the app may need other versions of the libraries that DevGuard uses.
        shutil.copytree(Path(__file__).parent, Path(tmp) / "own" / "devguard", ignore=IGNORE)
        run(["python", "-m", "devguard.attack", "--root", str(copy), "--job", str(job), "--out", str(out)],
            copy, timeout=900, python=settings.get("python"), PYTHONPATH=str(Path(tmp) / "own"))
        try:
            return json.loads(out.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            functions = list(dict.fromkeys(tuple(t[:2]) for t in targets))[share[0]::share[1]]
            return [{"path": t[0], "function": t[1], "category": t[2], "outcome": "unreachable",
                     "why": "the attack run stopped early"} for t in targets if tuple(t[:2]) in functions]
