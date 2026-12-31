"""Find bugs in two ways: scanners read the code, and attacks try the running app.

This stage runs the repository's code, so in CI it gets no secrets.
"""
from .sandbox import attack, load_config
from .scan import CWE, Finding, scan


def find(root, files):
    """Scanner findings, plus bugs that only an attack found. Each says how the attack went."""
    findings = {(f.path, f.function, f.category): f for f in scan(root, files)}
    targets = [[f.path, f.function, f.category, f.line] for f in findings.values() if f.function]
    attacks = {}
    for result in attack(root, load_config(root), targets, files):
        key = (result["path"], result["function"], result["category"])
        attacks[key] = {k: result[k] for k in ("outcome", "why", "tried", "proof", "request", "normal", "start", "signed_in", "hint") if k in result}
        if result["outcome"] == "worked":
            finding = findings.setdefault(key, Finding(
                key[0], result.get("line") or 1, key[1], key[2], CWE[key[2]], "An attack on the running app worked."))
            finding.tools.append("attack")
    return [{**f.to_dict(), "attack": attacks.get(key)}
            for key, f in sorted(findings.items(), key=lambda pair: (pair[1].path, pair[1].line, pair[1].category))]
