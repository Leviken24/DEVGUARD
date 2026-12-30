"""Score DevGuard on OWASP Benchmark for Python: scanners alone, and automatic attacks alone. No AI.

git clone --depth 1 https://github.com/OWASP-Benchmark/BenchmarkPython
pip install flask lxml ldap3 elementpath jsonpickle SQLAlchemy pyyaml
python benchmarks/owasp.py BenchmarkPython

This runs the benchmark's code, on a copy. Even-numbered cases were used while writing DevGuard.
Odd-numbered ones were kept aside, so only their score says anything about code it has not seen.
"""
import csv
import sys
from collections import Counter
from pathlib import Path

from devguard.sandbox import attack
from devguard.scan import scan

KINDS = {"sqli": "sql-injection", "cmdi": "command-injection", "pathtraver": "path-traversal",
         "xss": "cross-site-scripting", "codeinj": "code-injection", "deserialization": "unsafe-deserialization"}


def main(root):
    rows = csv.reader((Path(root) / "expectedresults-0.1.csv").open())
    cases = {r[0]: (KINDS[r[1]], r[2] == "true") for r in rows if len(r) > 2 and r[1] in KINDS}
    flagged = {(Path(f.path).stem, f.category) for f in scan(root, [f"testcode/{name}.py" for name in cases])}
    # A case that no attack could reach counts as not found.
    broken = {(Path(r["path"]).stem, r["category"]) for r in attack(
        root, {"attack": {"app": "app:app"}},
        [[f"testcode/{name}.py", f"{name}_post", kind] for name, (kind, _) in cases.items()])
        if r["outcome"] == "worked"}
    count = Counter((tool, int(name[-1]) % 2, kind, real, (name, kind) in hits)
                    for tool, hits in (("scan", flagged), ("attack", broken))
                    for name, (kind, real) in cases.items())
    for half, title in ((0, "Used while writing DevGuard"), (1, "Kept aside")):
        print(f"\n{title}\n\n| Bug type | Scanners: real bugs | Scanners: false alarms "
              "| Attacks: real bugs | Attacks: false alarms |\n|---|---|---|---|---|")
        total = [[0, 0] for _ in range(4)]
        for kind in KINDS.values():
            cells = []
            for i, (tool, real) in enumerate((t, r) for t in ("scan", "attack") for r in (True, False)):
                hit, miss = count[tool, half, kind, real, True], count[tool, half, kind, real, False]
                total[i][0] += hit
                total[i][1] += hit + miss
                cells.append(f"{hit} of {hit + miss}")
            print(f"| {kind} | {' | '.join(cells)} |")
        print("| **All** | " + " | ".join(f"**{hit} of {all_}**" for hit, all_ in total) + " |")


if __name__ == "__main__":
    main(sys.argv[1])
