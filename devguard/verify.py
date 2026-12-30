"""Decide whether a proposed fix works. No AI is involved here.

This stage runs the repository's code, so in CI it gets no secrets.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

from .scan import ScanError, scan
from .source import PatchError, replace_function

IGNORE = shutil.ignore_patterns(".git", ".venv", "venv", "node_modules", "__pycache__",
                                ".devguard_cache", ".pytest_cache", "out")


def load_config(root):
    path = Path(root) / ".devguard.toml"
    return tomllib.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def _run(command, cwd, function=""):
    """Exit code of a command run with a clean environment, or None on timeout."""
    command = [part.replace("{function}", function) for part in command]
    if command[0] == "python":
        command[0] = sys.executable
    env = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "TEMP", "TMP", "LANG") if k in os.environ}
    env.update(PYTHONDONTWRITEBYTECODE="1", HOME=str(cwd))
    try:
        return subprocess.run(command, cwd=cwd, env=env, capture_output=True, timeout=180).returncode
    except subprocess.TimeoutExpired:
        return None


def verify(root, items):
    root = Path(root).resolve()
    config = load_config(root)
    tests, exploit = config.get("test_command"), config.get("exploit_command")
    baseline = _run(tests, root) if tests else None
    # Items that already have a status were settled in an earlier round.
    return [item if "status" in item else _check(root, item, tests, exploit, baseline) for item in items]


def _check(root, item, tests, exploit, baseline):
    item = {**item, "checks": {}}
    checks, name = item["checks"], item["function"]
    # pytest exits with 0 = passed, 1 = a test failed, anything else = it did not run.
    before = _run(exploit, root, name) if exploit and name else None
    if before in (0, 1):
        checks["attack_worked_before"] = before == 1

    if item["verdict"] == "false_positive" and not item["fix"]:
        # The AI's word alone is not enough to hide a finding.
        item["status"] = {1: "dismissal_overruled", 0: "dismissed"}.get(before, "unconfirmed")
        return item
    if not item["fix"]:
        item["status"] = "no_fix"
        return item

    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp) / "repo"
        shutil.copytree(root, copy, ignore=IGNORE, symlinks=True)
        target = copy / item["path"]
        try:
            target.write_text(replace_function(target.read_text(encoding="utf-8"), name,
                                               item["fix"]["code"], item["fix"]["imports"]), encoding="utf-8")
            left = scan(copy, [item["path"]])
            checks["scanner_clean"] = item["id"] not in {f.id for f in left}
        except (PatchError, ScanError, OSError) as exc:
            item["status"], item["note"] = "rejected", f"The fix could not be applied and scanned: {exc}"
            return item
        if tests and baseline == 0:
            checks["tests_pass"] = _run(tests, copy) == 0
        if before in (0, 1):
            checks["attack_blocked_after"] = _run(exploit, copy, name) == 0

    # A scanner may still flag a correct fix, so with an attack test the attack decides.
    if checks.get("attack_worked_before") is False:
        item["status"] = "not_reproduced"
    elif checks.get("tests_pass") is False or checks.get("attack_blocked_after") is False:
        item["status"] = "rejected"
    elif checks.get("attack_worked_before") and checks.get("tests_pass"):
        item["status"] = "proven"
    else:
        item["status"] = "partly_checked" if checks["scanner_clean"] else "rejected"
    return item
