"""Decide whether a proposed fix works. No AI is involved here.

This stage runs the repository's code, so in CI it gets no secrets.
"""
import os
import re
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .sandbox import attack, copy_repo, load_config, run
from .scan import ScanError, scan
from .source import PatchError, replace_function

def verify(root, items):
    root = Path(root).resolve()
    config = load_config(root)
    tests, exploit = config.get("test_command"), config.get("exploit_command")
    baseline = run(tests, root) if tests else None
    # Items that already have a status were settled in an earlier round.
    check = lambda item: item if "status" in item else _check(root, item, tests, exploit, baseline, config)
    # Every fix is tested in its own copy, so several can run at once.
    with ThreadPoolExecutor(min(4, os.cpu_count() or 1)) as pool:
        return list(pool.map(check, items))


def _check(root, item, tests, exploit, baseline, config):
    item = {**item, "checks": {}}
    checks, name = item["checks"], item["function"]
    automatic = item.get("attack") or {}
    # pytest exits with 0 = passed, 1 = a test failed, anything else = it did not run.
    before = run(exploit, root, name) if exploit and name else None
    worked = before == 1 or automatic.get("outcome") == "worked"
    tried = worked or before == 0 or automatic.get("outcome") == "blocked"
    if tried:
        checks["attack_worked_before"] = worked

    if item["verdict"] == "false_positive" and not item["fix"]:
        # The AI's word alone is not enough to hide a finding.
        item["status"] = "dismissal_overruled" if worked else "dismissed" if tried else "unconfirmed"
        return item
    if not item["fix"]:
        item["status"] = "not_reproduced" if tried and not worked else "no_fix"
        return item

    with tempfile.TemporaryDirectory() as tmp:
        copy = copy_repo(root, tmp)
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
            checks["tests_pass"] = run(tests, copy) == 0
        after = []
        if before in (0, 1):
            after.append(run(exploit, copy, name) == 0)
        if automatic.get("outcome") == "worked":
            again = (attack(copy, config, [[item["path"], name, item["category"], None, automatic.get("start")]]) or [{}])[0]
            after.append(again.get("outcome") == "blocked")
            compared = _compare_answers(automatic.get("normal"), again.get("normal"))
            if compared:
                same = [pair for pair in compared if _words(pair[0]) == _words(pair[1])]
                # Refusing some odd inputs is fine, as with a list of allowed names. Refusing all of them is not.
                changed = [pair for pair in compared if pair not in same
                           and not (same and pair[1] and pair[1][0] in (400, 403, 404, 422))]
                checks["same_answer"] = not changed
                item["changed_answer"] = [_short(answer) for answer in changed[0]] if changed else None
        if after:
            checks["attack_blocked_after"] = all(after)

    # A scanner may still flag a correct fix, so with an attack test the attack decides.
    if checks.get("attack_worked_before") is False:
        item["status"] = "not_reproduced"
    elif False in (checks.get("tests_pass"), checks.get("attack_blocked_after"), checks.get("same_answer")):
        item["status"] = "rejected"
    elif checks.get("attack_worked_before") and (checks.get("tests_pass") or checks.get("same_answer")):
        item["status"] = "proven"
    else:
        # A blocked attack says more than a scanner warning, but only a full check counts as proven.
        item["status"] = "partly_checked" if checks["scanner_clean"] or checks.get("attack_blocked_after") else "rejected"
    return item


def _compare_answers(before, after):
    """(old, new) answers to harmless requests. Leaves out those with no steady, good answer before."""
    after = dict(after or [])
    return [(answer, after.get(route)) for route, answer in before or [] if answer and answer[0] < 400]


def _words(answer):
    """The answer without its spacing and quotes, which a harmless change may touch."""
    if not answer:
        return None
    # A bound number may arrive in quotes, and that changes nothing.
    queries = [re.sub(r"['\"\s]", "", query).lower() for query in answer[2]]
    return answer[0], answer[1].replace("'", '"').split(), queries


def _short(answer):
    if not answer:
        return "no steady answer"
    return f"status {answer[0]}: {answer[1][:300]}" + "".join(f"\nSQL: {query[:300]}" for query in answer[2][:3])
