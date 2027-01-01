"""Score Pipeline Guard on the test workflows of GitHub's own CodeQL.

    git clone --depth 1 --filter=blob:none --sparse https://github.com/github/codeql
    git -C codeql sparse-checkout set actions/ql/test/query-tests/Security/CWE-094
    python benchmarks/codeql_actions.py codeql odd

CodeQL's expected results are the answer key. Files at even positions were used while building Pipeline
Guard, and files at odd positions were kept aside. Nothing in the workflows is carried out.
"""
import re
import sys
from pathlib import Path

import yaml

from devguard.pipeline import _step_node, pipeline, workflow_files


def main(codeql, half="odd", verbose=False):
    root = Path(codeql) / "actions/ql/test/query-tests/Security/CWE-094"
    files = workflow_files(root)
    chosen = {f for i, f in enumerate(files) if (i % 2 == 1) == (half == "odd")}
    holes = set()
    for answers in root.glob("CodeInjection*.expected"):
        rows = answers.read_text(encoding="utf-8").split("#select")[1].splitlines()
        holes |= {(m[1], int(m[2])) for row in rows if (m := re.match(r"\| ([^|:]+):(\d+):", row)) and m[1] in chosen}
    found = [i for i in pipeline(root, chosen) if i["category"] == "workflow-injection" and i["path"] in chosen]
    steps = {}
    for item in found:
        node = _step_node(yaml.compose((root / item["path"]).read_text(encoding="utf-8"), yaml.BaseLoader), (item["job"], item["step"]))
        steps[item["id"] + str(item["step"])] = (item, node.start_mark.line + 1, node.end_mark.line + 1)
    reported = [s for s in steps.values() if s[0]["status"] != "dismissed"]
    covers = lambda s, hole: s[0]["path"] == hole[0] and s[1] <= hole[1] <= s[2]
    hit = {h for h in holes if any(covers(s, h) for s in reported)}
    extra = [s for s in reported if not any(covers(s, h) for h in holes)]
    status = [s[0]["status"] for s in reported]
    print(f"{half} files: {len(chosen)}")
    print(f"Holes found: {len(hit)} of {len(holes)}")
    print(f"Steps reported that are not in the answer key: {len(extra)}")
    print(f"Steps reported: {len(reported)}, fix proven {status.count('proven')}, partly checked {status.count('partly_checked')}, "
          f"rejected {status.count('rejected')}, manual {status.count('no_fix')}")
    if verbose:
        for hole in sorted(holes - hit):
            print("missed", *hole)
        for item, first, last in extra:
            print("extra", item["path"], first, last, item["trace"], item["status"])
        for item, *_ in reported:
            if item["status"] != "proven":
                print(item["status"], item["path"], item["line"], item["note"][:150], item["checks"])


if __name__ == "__main__":
    main(*sys.argv[1:3], verbose="-v" in sys.argv)
