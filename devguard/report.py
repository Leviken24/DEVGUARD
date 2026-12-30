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
    "unconfirmed": "AI thinks this is safe, but nothing confirms it",
    "dismissed": "Probably a false alarm",
}
CHECKS = {
    "attack_worked_before": ("Attack worked before the fix", "Attack did not work on the original code"),
    "attack_blocked_after": ("Attack is blocked after the fix", "Attack still works after the fix"),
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


def comment(items):
    lines = [MARKER, "## AI-DevGuard", ""]
    if not items:
        return "\n".join(lines + ["No known kind of security bug found in the changed files."])
    order = list(TITLES)
    items = sorted(items, key=lambda i: order.index(i["status"]))
    hidden = [i for i in items if i["status"] in ("dismissed", "not_reproduced")]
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
        for key, value in item["checks"].items():
            lines.append(f"- {'✅' if value else '❌'} {CHECKS[key][0 if value else 1]}")
        if item["status"] == "unconfirmed":
            lines.append("- There is no attack test for this function, and the AI is often wrong. Check it yourself.")
        if item["note"]:
            lines.append(f"- {clean(item['note'])}")
        if item.get("tries", 1) > 1 and item["fix"]:
            lines.append("- This is the AI's second try, after the first fix failed or was missing.")
        # A rejected fix is never shown: someone might paste it.
        if item["fix"] and item["status"] in ("proven", "partly_checked"):
            if item["status"] == "partly_checked":
                lines.append("- There is no complete attack test for this function, so review it carefully.")
            lines += ["", f"**Suggested fix:** {clean(item['fix']['explanation'])}", "",
                      fenced(item["fix"]["diff"], "diff")]
        lines.append("")
    if hidden:
        lines += ["<details><summary>Probably harmless</summary>", ""]
        lines += [f"- {code(i['path'])} line {clean(i['line'])}, {clean(i['category'])} in {code(i['function'])}: "
                  + ("the test attack did not work." if i["status"] == "not_reproduced" else clean(i["reason"]))
                  for i in hidden]
        lines += ["", "</details>"]
    text = "\n".join(lines)
    return text if len(text) < 60000 else text[:59000] + "\n\n(The rest was cut because it is too long.)"


def _scores(flagged, bugs):
    hit = len(flagged & bugs)
    percent = lambda a, b: f"{100 * a / b:.0f}%" if b else "n/a"
    return f"{hit} of {len(bugs)} | {len(flagged - bugs)} | {percent(hit, len(flagged))} | {percent(hit, len(bugs))}"


def evaluation(items, truth, model):
    """Compare results with the answer key. Every number is counted, none estimated."""
    known = {(name, t["category"]) for name, t in truth.items()}
    bugs = {(name, t["category"]) for name, t in truth.items() if t["vulnerable"]}
    key = lambda i: (i["function"], i["category"])
    found = {key(i) for i in items} & known
    kept = {key(i) for i in items if i["verdict"] != "false_positive"} & known
    triaged = sum(bool(i.get("triaged")) for i in items)
    count = lambda status: sum(i["status"] == status for i in items)
    proposed = sum(bool(i["fix"]) for i in items)
    lines = ["## AI-DevGuard evaluation", "",
             f"{len(truth)} test functions: {len(bugs)} vulnerable, {len(truth) - len(bugs)} safe lookalikes. "
             f"Model: `{model}`.", "",
             "| Stage | Bugs found | False alarms | Precision | Recall |", "|---|---|---|---|---|",
             f"| Scanners only | {_scores(found, bugs)} |"]
    if triaged:
        lines.append(f"| Scanners + AI triage | {_scores(kept, bugs)} |")
        shown = {key(i) for i in items if i["status"] not in ("dismissed", "not_reproduced")} & known
        lines.append(f"| Scanners + AI triage + attack tests | {_scores(shown, bugs)} |")
    lines += ["", f"- Findings reviewed by the AI: {triaged} of {len(items)}",
              f"- Fixes proposed: {proposed}", f"- Fixes proven: {count('proven')}, of which {sum(i['status'] == 'proven' and i.get('tries', 1) > 1 for i in items)} on the second try",
              f"- Fixes rejected by the checks: {count('rejected')}",
              f"- Real bugs the AI wrongly dismissed: {len(found & bugs) - len(kept & bugs)}"]
    if not triaged:
        lines += ["", "**The AI did not run, so this is not an AI result.** "
                  + next((i["note"] for i in items if i["note"]), "")]
    return "\n".join(lines)
