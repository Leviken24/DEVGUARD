"""Full pipeline on the demo app, with real scanners and real exploits.

Only the AI is replaced: a small local server returns prepared answers. These
tests prove the machinery and the safety checks. They say nothing about how good
a real model is; the Evaluate workflow measures that.
"""
import functools
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from devguard.find import find
from devguard.llm import LLM, LLMUnavailable
from devguard.propose import propose, retry
from devguard.report import comment
from devguard.scan import python_files, scan, without_slices
from devguard.verify import verify

ROOT = Path(__file__).parent.parent
TRUTH = json.loads((ROOT / "demo_app/ground_truth.json").read_text())

GOOD = {
    "find_user": ('''@bp.get("/user")
def find_user():
    name = request.args.get("name", "")
    rows = db().execute("SELECT name, email FROM users WHERE name = ?", (name,)).fetchall()
    return jsonify(rows)''', []),
    "ping": ('''@bp.get("/ping")
def ping():
    host = request.args.get("host", "")
    return subprocess.check_output(["echo", "PING", host.split()[0] if host.split() else ""], text=True)''', []),
    "download": ('''@bp.get("/download")
def download():
    base = Path(folder("files")).resolve()
    target = (base / request.args.get("name", "")).resolve()
    if not target.is_relative_to(base):
        abort(403)
    return target.read_text()''', []),
}
BAD = {
    # Escapes quotes, but this query has no quotes to escape.
    "get_order": ('''@bp.get("/order")
def get_order():
    order_id = request.args.get("id", "0").replace("'", "''")
    rows = db().execute("SELECT id, item FROM orders WHERE id = " + order_id).fetchall()
    return jsonify(rows)''', []),
    # Classic weak fix: "....//" becomes "../" again.
    "read_note": ('''@bp.get("/note")
def read_note():
    name = request.args.get("name", "").replace("../", "")
    return Path(folder("notes"), name).read_text()''', []),
    # Blocks the attack by breaking the feature.
    "login": ('''@bp.post("/login")
def login():
    abort(401)''', []),
}

SECOND = {
    # Different from the first try, but just as broken.
    "login": ('''@bp.post("/login")
def login():
    abort(403)''', []),
    "get_order": ('''@bp.get("/order")
def get_order():
    order_id = request.args.get("id", "0")
    rows = db().execute("SELECT id, item FROM orders WHERE id = ?", (order_id,)).fetchall()
    return jsonify(rows)''', []),
    "banner": ('''@bp.get("/banner")
def banner():
    text = request.args.get("text", "")
    return subprocess.check_output(["echo", text], text=True)''', []),
}


@pytest.fixture
def ai():
    """Local stand-in for the AI service. Tests may change .verdicts and .statuses."""
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            status = server.statuses.pop(0) if server.statuses else 200
            system, user = (m["content"] for m in body["messages"])
            name = re.search(r"def (\w+)\(", user.split("<function>")[1]).group(1)
            if "security scanner alerts" in system:
                answer = {"verdict": server.verdicts.get(name, "real"), "reason": f"about {name}"}
            else:
                server.asked.append(user)
                second = "earlier_fix" in user or name == "banner"
                code, imports = {**GOOD, **BAD, **(SECOND if second else {})}[name]
                answer = {"code": code, "imports": imports, "explanation": "test fix"}
            data = json.dumps({"choices": [{"message": {"content": json.dumps(answer)}}]}).encode()
            self.send_response(status)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    server.verdicts, server.statuses, server.asked = {}, [], []
    threading.Thread(target=server.serve_forever, daemon=True).start()
    server.llm = LLM(f"http://127.0.0.1:{server.server_port}", "stub", "key", cache=None, pause=0)
    yield server
    server.shutdown()


@pytest.fixture(scope="module")
def findings():
    """Everything planted on purpose, by function."""
    return {i["function"]: i for i in found_items() if i["category"] == TRUTH[i["function"]]["category"]}


@functools.cache
def found_items():
    return find(ROOT, ["demo_app/app.py", "demo_app/more.py"])


def test_scanners_flag_every_function_including_lookalikes(findings):
    assert {n for n, f in findings.items() if "semgrep" in f["tools"]} == set(TRUTH)


def test_automatic_attacks_agree_with_the_answer_key(findings):
    outcomes = {n: f["attack"]["outcome"] for n, f in findings.items()}
    # The signed cookie cannot be forged, so nothing ever gets as far as loading it.
    assert outcomes.pop("load_session") == "unreachable"
    assert outcomes == {n: "worked" if TRUTH[n]["vulnerable"] else "blocked" for n in outcomes}
    assert "/tmp/devguard-was-here" in findings["import_settings"]["attack"]["request"]


def test_attacks_find_bugs_the_scanners_missed():
    extra = {(i["function"], i["category"]) for i in found_items() if i["tools"] == ["attack"]}
    assert extra == {("greet", "cross-site-scripting"), ("count_lines", "path-traversal")}


def test_answer_key_matches_real_exploits(findings):
    items = [{**f, "attack": None, "verdict": "real", "reason": "", "note": "", "fix": None} for f in findings.values()]
    results = verify(ROOT, items)
    assert {r["function"]: r["checks"]["attack_worked_before"] for r in results} == \
        {n: t["vulnerable"] for n, t in TRUTH.items()}


def test_good_fixes_are_proven_and_bad_ones_rejected(ai, findings):
    chosen = [findings[n] for n in [*GOOD, *BAD]]
    before = (ROOT / "demo_app/app.py").read_text()
    results = {r["function"]: r for r in verify(ROOT, propose(ROOT, chosen, ai.llm))}
    assert {n: r["status"] for n, r in results.items()} == {
        **dict.fromkeys(GOOD, "proven"), **dict.fromkeys(BAD, "rejected")}
    assert results["read_note"]["checks"]["attack_blocked_after"] is False
    assert results["login"]["checks"]["tests_pass"] is False
    assert (ROOT / "demo_app/app.py").read_text() == before  # the real file is never touched
    text = comment(list(results.values()))
    assert "3 with a proven fix" in text and 'replace("../"' not in text


def by_hand(finding):
    """The same finding where no automatic attack was possible, so only the written one decides."""
    return {**finding, "attack": None}


def test_ai_cannot_wave_through_an_exploitable_bug(ai, findings):
    ai.verdicts = {"banner": "false_positive", "avatar": "false_positive"}
    results = verify(ROOT, propose(ROOT, [by_hand(findings["banner"]), by_hand(findings["avatar"])], ai.llm))
    assert [r["status"] for r in results] == ["dismissal_overruled", "dismissed"]


def test_ai_alone_cannot_hide_a_finding(ai, tmp_path):
    (tmp_path / "a.py").write_text("from flask import request\n\n\ndef f():\n    return open(request.args['a'])\n")
    ai.verdicts = {"f": "false_positive"}
    results = verify(tmp_path, propose(tmp_path, find(tmp_path, ["a.py"]), ai.llm))
    assert [r["status"] for r in results] == ["unconfirmed"]
    assert "1 to review" in comment(results) and "Check it yourself" in comment(results)


def test_failed_fixes_get_one_more_try(ai, findings):
    ai.verdicts = {"banner": "false_positive"}
    chosen = [findings["ping"], findings["get_order"], findings["login"], by_hand(findings["banner"])]
    first = verify(ROOT, propose(ROOT, chosen, ai.llm))
    assert [r["status"] for r in first] == ["proven", "rejected", "rejected", "dismissal_overruled"]
    ai.asked.clear()
    again = retry(ROOT, first, ai.llm)
    assert ["status" in r for r in again] == [True, False, False, False]  # only new fixes are checked again
    assert len(ai.asked) == 3 and "attack still works" in ai.asked[0] and "normal tests fail" in ai.asked[1]
    second = verify(ROOT, again)
    assert [r["status"] for r in second] == ["proven", "proven", "rejected", "proven"]
    assert second[0] is first[0]
    assert retry(ROOT, second, ai.llm) == second  # never a third try
    assert "second try" in comment(second)


def test_retry_ignores_paths_outside_the_repo(ai, findings):
    item = {**findings["login"], "path": "../secret.py", "status": "rejected", "checks": {}, "fix": None}
    assert retry(ROOT, [item], ai.llm) == [item] and not ai.asked


def test_request_data_is_followed_through_slices_and_containers(tmp_path):
    steps = {"cut": "b = p[1:-1]", "tail": "b = p[2:]", "box": "l = []\n    l.append(p)\n    b = l[0]",
             "grow": "s = 'x'\n    s += p\n    b = s[1:]"}
    (tmp_path / "a.py").write_text("from flask import request\n" + "".join(
        f"\n\ndef {name}():\n    p = request.args['a']\n    {code}\n    return open(b)\n" for name, code in steps.items()))
    assert {f.function for f in scan(tmp_path, ["a.py"])} == set(steps)


def test_slices_are_hidden_without_moving_lines():
    source = 'x = "é" + a[1:b[2:3]]\ny = a[\n    1:\n    2]\nz = a[1]\n'
    hidden = without_slices(source)
    assert ":" not in hidden and hidden.count("\n") == source.count("\n") and "z = a[1]" in hidden
    assert without_slices("def broken(:") == "def broken(:"


def test_rate_limit_is_retried(ai):
    ai.statuses = [429, 503]
    assert ai.llm.ask("security scanner alerts", "<function>def x()")["verdict"] == "real"


def test_findings_survive_without_ai(findings):
    llm = LLM(url="http://127.0.0.1:9", cache=None, pause=0)  # nothing listens here
    with pytest.raises(LLMUnavailable):
        llm.ask("a", "b")
    item = propose(ROOT, [by_hand(findings["ping"])], llm)[0]
    assert item["verdict"] == "unsure" and "AI step skipped" in item["note"]


def test_suppression_comments_are_ignored(tmp_path):
    (tmp_path / "a.py").write_text(
        "import os\nfrom flask import request\n\n\ndef f():\n    os.popen('x ' + request.args['a'])  # nosec nosemgrep\n")
    assert scan(tmp_path, ["a.py"])[0].tools == ["bandit", "semgrep"]


def test_links_out_of_the_repo_are_ignored(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (tmp_path / "secret.py").write_text("KEY = 1\n")
    (repo / "link.py").symlink_to(tmp_path / "secret.py")
    (repo / "ok.py").write_text("")
    assert python_files(repo, ["link.py", "../secret.py", "ok.py", "gone.py"]) == ["ok.py"]
