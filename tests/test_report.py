from devguard.report import clean, comment, evaluation, fenced, sarif


def item(**changes):
    base = dict(id="a", path="a.py", line=1, function="f", category="sql-injection", cwe="CWE-89",
                message="", tools=["bandit"], verdict="real", reason="", note="", checks={},
                fix=None, status="no_fix")
    return {**base, **changes}


def test_ai_text_cannot_inject_markup():
    out = clean("<img src=x> @someone [click](https://evil.test) ```")
    assert "<" not in out and "@someone" not in out and "https://" not in out and "[click]" not in out


def test_fence_is_longer_than_content():
    assert fenced("```", "diff").startswith("````diff\n")


def test_rejected_fix_is_never_shown():
    fix = {"diff": "BADDIFF", "explanation": "", "code": "", "imports": []}
    assert "BADDIFF" not in comment([item(status="rejected", fix=fix)])
    assert "BADDIFF" in comment([item(status="proven", fix=fix)])


def test_evaluation_counts():
    truth = {n: {"vulnerable": v, "category": "sql-injection"} for n, v in
             {"a": True, "b": True, "c": False, "d": False}.items()}
    items = [item(function="a", triaged=True, status="proven"),
             item(function="b", triaged=True, verdict="false_positive", status="dismissed"),
             item(function="c", triaged=True, verdict="false_positive", status="dismissed")]
    out = evaluation(items, truth, "m")
    assert "| Scanners only | 2 of 2 | 1 | 67% | 100% |" in out
    assert "| Scanners + AI triage | 1 of 2 | 0 | 100% | 50% |" in out
    assert "wrongly called safe: 1" in out


def test_evaluation_says_when_ai_did_not_run():
    out = evaluation([item(function="a", note="AI step skipped: x.")],
                     {"a": {"vulnerable": True, "category": "sql-injection"}}, "m")
    assert "not an AI result" in out and "AI triage" not in out


def test_security_tab_gets_real_bugs_but_not_harmless_ones():
    worked = {"outcome": "worked", "proof": "our command ran on the server"}
    items = [item(status="proven", attack=worked), item(id="b", status="not_reproduced"), item(id="c", status="unconfirmed")]
    unchecked = [{k: v for k, v in item(id=i, attack=a).items() if k not in ("status", "checks", "fix", "verdict")}
                 for i, a in (("d", worked), ("e", {"outcome": "blocked"}), ("f", None))]
    results = sarif(items + unchecked)["runs"][0]["results"]
    assert [(r["partialFingerprints"]["devguard/v1"], r["level"]) for r in results] == [
        ("a", "error"), ("c", "warning"), ("d", "error"), ("f", "warning")]
    assert "2 to review" in comment(unchecked) and "Possible bug" in comment(unchecked)
