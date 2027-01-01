"""Score Pipeline Guard on the test workflows of GitHub's own CodeQL.

    git clone --depth 1 --filter=blob:none --sparse https://github.com/github/codeql
    git -C codeql sparse-checkout set actions/ql/test/query-tests/Security
    python benchmarks/codeql_actions.py codeql

CodeQL's expected results are the answer key. Files at even positions were used while building Pipeline
Guard, and files at odd positions were kept aside. Nothing in the workflows is carried out.

The key is older than July 2026, when actions/checkout began to refuse a stranger's code by itself. For the
third set, every checkout is therefore pinned to an older version first, in a copy. Otherwise safe steps
would count as missed holes.
"""
import re
import shutil
import sys
import tempfile
from pathlib import Path

import yaml

from devguard.pipeline import _step_node, pipeline, workflow_files

# folder, answer files, answer files for less serious cases (never counted as extra), categories, what has to match
SETS = {
    "text that becomes a command": ("CWE-094", "CodeInjection*", "", {"workflow-injection"}, "step"),
    "text that plants environment variables": ("CWE-077", "Env*", "", {"environment-injection"}, "step"),
    "a stranger's code that runs": ("CWE-829", "*Critical", "Untrusted*|Artifact*", {"unsafe-checkout", "poisoned-artifact"}, "job"),
}


def rows(root, patterns, chosen):
    found = set()
    for pattern in filter(None, patterns.split("|")):
        for answers in root.glob(pattern + ".expected"):
            text = answers.read_text(encoding="utf-8").split("#select")[-1]
            found |= {(m[1], int(m[2])) for row in text.splitlines() if (m := re.match(r"\| ([^|:]+):(\d+):", row)) and m[1] in chosen}
    return found


def span(root, item, what):
    """First and last line of the step or the job the finding is in."""
    tree = yaml.compose((root / item["path"]).read_text(encoding="utf-8"), yaml.BaseLoader)
    if what == "job" and item["job"]:
        node = next(v for k, v in next(v for k, v in tree.value if k.value == "jobs").value if k.value == item["job"])
    else:
        node = tree if what == "job" else _step_node(tree, (item["job"], item["step"]))
    return node.start_mark.line + 1, node.end_mark.line + 1


def score(codeql, name, half, verbose):
    folder, *_, what = SETS[name]
    source = Path(codeql) / "actions/ql/test/query-tests/Security" / folder
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(shutil.copytree(source, Path(tmp) / "set"))
        if what == "job":
            for path in map(root.joinpath, workflow_files(root)):
                text = path.read_text(encoding="utf-8")
                path.write_text(re.sub(r"actions/checkout@[^\s#]+([ \t]*#[ \t]*v[\d.]+)?", "actions/checkout@v4.1.0", text), encoding="utf-8")
        compare(root, name, half, verbose)


def compare(root, name, half, verbose):
    _, answers, milder, categories, what = SETS[name]
    chosen = {f for i, f in enumerate(workflow_files(root)) if (i % 2 == 1) == (half == "odd")}
    holes, milder = rows(root, answers, chosen), rows(root, milder, chosen)
    found = [(i, *span(root, i, what)) for i in pipeline(root, chosen)
             if i["category"] in categories and i["path"] in chosen and i["status"] != "dismissed"]
    covers = lambda f, hole: f[0]["path"] == hole[0] and f[1] <= hole[1] <= f[2]
    hit = {h for h in holes if any(covers(f, h) for f in found)}
    extra = [f for f in found if not any(covers(f, h) for h in holes | milder)]
    status = [f[0]["status"] for f in found]
    counts = ", ".join(f"{status.count(s)} {label}" for s, label in
                       (("proven", "fixes proven"), ("partly_checked", "partly checked"), ("rejected", "rejected"), ("no_fix", "manual")))
    print(f"{name}, {half} files ({len(chosen)}): {len(hit)} of {len(holes)} holes found, {len(extra)} reports not in the key. {counts}")
    if verbose:
        for hole in sorted(holes - hit):
            print("  missed", *hole)
        for item, first, last in extra:
            print("  extra", item["path"], first, last, item["trace"], item["status"])
        for item, *_ in found:
            if item["status"] not in ("proven", "no_fix"):
                print("  ", item["status"], item["path"], item["line"], item["note"][:150], item["checks"])


if __name__ == "__main__":
    halves = [h for h in ("even", "odd") if h in sys.argv] or ["even", "odd"]
    for kind in SETS:
        for part in halves:
            if not any(a in SETS for a in sys.argv) or kind in sys.argv:
                score(sys.argv[1], kind, part, "-v" in sys.argv)
