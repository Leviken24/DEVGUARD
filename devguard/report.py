"""Turn results into a pull request comment and an evaluation table."""
import re

MARKER = "<!-- ai-devguard -->"
TITLES = {
    "proven": "Fix proven",
    "partly_checked": "Fix partly checked",
    "rejected": "Fix rejected",
    "no_fix": "Needs a manual fix",
    "dismissal_overruled": "AI said safe, but the attack works",
    "not_reproduced": "Could not reproduce",
    "unverified": "Possible bug",
    "unconfirmed": "AI thinks this is safe, but nothing confirms it",
    "dismissed": "Probably a false alarm",
}
HARMLESS = ("dismissed", "not_reproduced")
CHECKS = {
    "attack_worked_before": ("Attack worked before the fix", "Attack did not work on the original code"),
    "attack_blocked_after": ("Attack is blocked after the fix", "Attack still works after the fix"),
    "same_answer": ("A harmless request still gets the same answer", "A harmless request now gets a different answer"),
    "same_commands": ("With a harmless value, the script still runs the same commands", "The rewritten script runs different commands"),
    "tests_pass": ("Existing tests pass", "Existing tests break"),
    "scanner_clean": ("Scanners no longer flag it", "Scanners still flag it"),
}


def clean(text):
    """AI text is untrusted: no HTML, links, images, mentions or formatting."""
    text = re.sub(r"\s+", " ", str(text)).replace("&", "&amp;").replace("<", "&lt;")
    text = re.sub(r"https?://", "", text)
    return re.sub(r"([\\`*_\[\]()#|!~])", r"\\\1", text).replace("@", "@\u200b")


def code(text):
    """Inline code. Results come from a job that ran untrusted code, so strip anything odd."""
    return "`" + re.sub(r"[`\s<>]+", " ", str(text)) + "`"


def fenced(text, language):
    longest = max((len(m) for m in re.findall(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}{language}\n{text}\n{fence}"


def _status(item):
    """The status, also for findings that skipped the AI and the fixing."""
    outcome = (item.get("attack") or {}).get("outcome")
    return item.get("status") or {"worked": "no_fix", "blocked": "not_reproduced"}.get(outcome, "unverified")


def sarif(items):
    """The findings in the format of GitHub's Security tab. Harmless ones are left out."""
    results, rules = [], {}
    for item in items:
        if _status(item) in HARMLESS:
            continue
        name, cwe = str(item["category"]), str(item["cwe"])
        rules[name] = {"id": name, "name": name, "shortDescription": {"text": f"{name} ({cwe})"},
                       "properties": {"tags": ["security", f"external/cwe/{cwe.lower()}"], "security-severity": str(item.get("severity", "8.8"))}}
        attack = item.get("attack") or {}
        pipeline = item.get("kind") == "pipeline"
        proven = attack.get("outcome") == "worked" or (item.get("checks") or {}).get("attack_worked_before") is True
        text = "A real attack on this function worked" + (f": {attack['proof']}." if attack.get("proof") else ".") \
            if proven else "Possible bug, not confirmed by an attack. " + str(item["message"])
        if pipeline:
            text = f"{item['message']} {item['impact']}"
        results.append({"ruleId": name, "level": "error" if proven else "warning",
                        "message": {"text": f"{name} in {item['function'] or 'module'}. {text}"},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": str(item["path"])},
                                                            "region": {"startLine": int(item["line"])}}}],
                        "partialFingerprints": {"devguard/v1": str(item["id"])}})
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "DevGuard", "rules": list(rules.values()),
                                          "informationUri": "https://github.com/Leviken24/DEVGUARD"}},
                      "results": results}]}


def comment(items):
    items = [{"status": _status(i), "checks": {}, "reason": "", "note": "", "fix": None, **i} for i in items]
    lines = [MARKER, "## AI-DevGuard", ""]
    if not items:
        return "\n".join(lines + ["No known kind of security bug found in the changed files."])
    order = list(TITLES)
    items = sorted(items, key=lambda i: order.index(i["status"]))
    hidden = [i for i in items if i["status"] in HARMLESS]
    shown = [i for i in items if i not in hidden]
    proven = sum(i["status"] == "proven" for i in items)
    lines += [f"**{len(shown)} to review, {proven} with a proven fix, {len(hidden)} probably harmless.** "
              "Nothing is changed automatically.", ""]
    for item in shown:
        lines += [f"### {TITLES[item['status']]}: {clean(item['category'])} in {code(item['function'] or 'module')}",
                  f"{code(item['path'])} line {clean(item['line'])}, {clean(item['cwe'])}, "
                  f"found by {clean(' and '.join(item['tools']))}", ""]
        if item["reason"]:
            lines += [f"**AI's view:** {clean(item['reason'])}", ""]
        if item.get("kind") == "pipeline":
            lines += [clean(item["message"]), "", "**Path:** " + " → ".join(code(step) for step in item["trace"]), "",
                      f"**Who can use it:** {clean(item['impact'])}", ""]
        for key, value in item["checks"].items():
            lines.append(f"- {'✅' if value else '❌'} {CHECKS[key][0 if value else 1]}")
        proof = item.get("attack") or {}
        if proof.get("outcome") == "worked" and item.get("kind") == "pipeline":
            lines += ["", f"**Proof:** {clean(proof['proof'])} when the text was:", "", fenced(str(proof["request"]), "text"), ""]
        elif proof.get("outcome") == "worked":
            how = "The request, to repeat on a test copy" + (" while signed in" if proof.get("signed_in") else "")
            lines += ["", f"**Proof:** {clean(proof.get('proof', ''))}. {how}:", "",
                      fenced(str(proof.get("request", ""))[:1500], "bash"), ""]
        elif proof.get("why") and item["status"] in ("unverified", "unconfirmed", "partly_checked", "no_fix"):
            lines.append(f"- No automatic attack was possible: {clean(proof['why'])}")
        if item["status"] == "unconfirmed":
            lines.append("- No attack was able to test this, and the AI is often wrong. Check it yourself.")
        if item["note"]:
            lines.append(f"- {clean(item['note'])}")
        if item.get("tries", 1) > 1 and item["fix"]:
            lines.append("- This is the AI's second try, after the first fix failed or was missing.")
        if item["fix"] and re.search(r"not in [\[({]", item["fix"]["code"]) and item["status"] in ("proven", "partly_checked"):
            lines.append("- The fix allows only a fixed list of values. Check that the list is complete.")
        # A rejected fix is never shown: someone might paste it.
        if item["fix"] and item["status"] in ("proven", "partly_checked"):
            if item["status"] == "partly_checked":
                lines.append("- No attack was able to test this fix fully, so review it carefully.")
            lines += ["", f"**Suggested fix:** {clean(item['fix']['explanation'])}", "",
                      fenced(item["fix"]["diff"], "diff")]
        lines.append("")
    if hidden:
        lines += ["<details><summary>Probably harmless</summary>", ""]
        lines += [f"- {code(i['path'])} line {clean(i['line'])}, {clean(i['category'])} in {code(i['function'])}: "
                  + _why_harmless(i)
                  for i in hidden]
        lines += ["", "</details>"]
    text = "\n".join(lines)
    return text if len(text) < 60000 else text[:59000] + "\n\n(The rest was cut because it is too long.)"


def _why_harmless(item):
    if item["status"] == "dismissed":
        return clean(item["reason"])
    tried = (item.get("attack") or {}).get("tried")
    return f"{clean(tried)} attacks reached this function and none worked." if tried else "the test attack did not work."


def _scores(flagged, bugs):
    hit = len(flagged & bugs)
    percent = lambda a, b: f"{100 * a / b:.0f}%" if b else "n/a"
    return f"{hit} of {len(bugs)} | {len(flagged - bugs)} | {percent(hit, len(flagged))} | {percent(hit, len(bugs))}"


def evaluation(items, truth, model):
    """Compare results with the answer key. Every number is counted, none estimated."""
    known = {(name, t["category"]) for name, t in truth.items()}
    bugs = {(name, t["category"]) for name, t in truth.items() if t["vulnerable"]}
    key = lambda i: (i["function"], i["category"])
    found = {key(i) for i in items if i["tools"] != ["attack"]} & known
    attacked = any((i.get("attack") or {}).get("outcome") in ("worked", "blocked") for i in items)
    kept = {key(i) for i in items if i["verdict"] != "false_positive"} & known
    triaged = sum(bool(i.get("triaged")) for i in items)
    count = lambda status: sum(i["status"] == status for i in items)
    proposed = sum(bool(i["fix"]) for i in items)
    lines = ["## AI-DevGuard evaluation", "",
             f"{len(truth)} test functions: {len(bugs)} vulnerable, {len(truth) - len(bugs)} safe lookalikes. "
             f"Model: `{model}`.", "",
             "| Stage | Bugs found | False alarms | Precision | Recall |", "|---|---|---|---|---|",
             f"| Scanners only | {_scores(found, bugs)} |"]
    if attacked:
        lines.append(f"| Automatic attacks alone | {_scores({key(i) for i in items if (i.get('attack') or {}).get('outcome') == 'worked'} & known, bugs)} |")
        shown = {key(i) for i in items if i["status"] not in ("dismissed", "not_reproduced")} & known
        lines.append(f"| What the bot reports in the end | {_scores(shown, bugs)} |")
    elif triaged:
        lines.append(f"| Scanners + AI triage | {_scores(kept, bugs)} |")
        shown = {key(i) for i in items if i["status"] not in ("dismissed", "not_reproduced")} & known
        lines.append(f"| Scanners + AI triage + attack tests | {_scores(shown, bugs)} |")
    lines += ["", f"- Findings only the AI could judge, because no attack reached them: {triaged} of {len(items)}",
              f"- Fixes proposed: {proposed}", f"- Fixes proven: {count('proven')}, of which {sum(i['status'] == 'proven' and i.get('tries', 1) > 1 for i in items)} on the second try",
              f"- Fixes rejected by the checks: {count('rejected')}",
              f"- Real bugs the AI wrongly called safe: {len((found - kept) & bugs)}"]
    extra = sorted({key(i) for i in items if (i.get("attack") or {}).get("outcome") == "worked"} - known)
    if extra:
        lines.append(f"- Also proven by an attack, but not planted on purpose: {', '.join(f'{c} in `{n}`' for n, c in extra)}")
    if not triaged and not proposed:
        lines += ["", "**The AI did not run, so this is not an AI result.** "
                  + next((i["note"] for i in items if i["note"]), "")]
    return "\n".join(lines)
