"""Score the scanners on OWASP Benchmark for Python. No AI, no attack tests.

git clone --depth 1 https://github.com/OWASP-Benchmark/BenchmarkPython
python benchmarks/owasp.py BenchmarkPython

Even-numbered cases were used while writing the rules. Odd-numbered ones were kept aside,
so only their score says anything about code the rules have not seen.
"""
import csv
import sys
from collections import Counter
from pathlib import Path

from devguard.scan import scan

KINDS = {"sqli": "sql-injection", "cmdi": "command-injection", "pathtraver": "path-traversal",
         "xss": "cross-site-scripting", "codeinj": "code-injection", "deserialization": "unsafe-deserialization"}


def main(root):
    rows = csv.reader((Path(root) / "expectedresults-0.1.csv").open())
    cases = {r[0]: (KINDS[r[1]], r[2] == "true") for r in rows if len(r) > 2 and r[1] in KINDS}
    found = {(Path(f.path).stem, f.category) for f in scan(root, [f"testcode/{name}.py" for name in cases])}
    count = Counter((int(name[-1]) % 2, kind, real, (name, kind) in found) for name, (kind, real) in cases.items())
    for half, title in ((0, "Used while writing the rules"), (1, "Kept aside")):
        print(f"\n{title}\n\n| Bug type | Real bugs found | Safe cases flagged |\n|---|---|---|")
        for kind in KINDS.values():
            score = [f"{count[half, kind, real, True]} of {count[half, kind, real, True] + count[half, kind, real, False]}"
                     for real in (True, False)]
            print(f"| {kind} | {score[0]} | {score[1]} |")


if __name__ == "__main__":
    main(sys.argv[1])
