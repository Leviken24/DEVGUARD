"""The automatic attacker, on small apps written for these tests. No scanners and no AI."""
import json

import pytest

from devguard.sandbox import attack
from devguard.verify import verify


def run(folder, code, function, category, line=None, **settings):
    (folder / "app.py").write_text("import os, sqlite3, subprocess\nfrom flask import *\napp = Flask(__name__)\n" + code)
    return attack(folder, {"attack": settings}, [["app.py", function, category, line]])[0]


VULNERABLE = {
    "path_value": ("path-traversal", '@app.get("/f/<path:name>")\ndef f(name):\n    return open("files/" + name).read()\n'),
    "json_body": ("sql-injection", '''@app.post("/f")
def f():
    name = request.get_json()["name"]
    return str(sqlite3.connect(":memory:").execute("SELECT '%s'" % name).fetchall())
'''),
    "header": ("command-injection", '@app.get("/f")\ndef f():\n    return os.popen("echo " + request.headers["X-Host"]).read()\n'),
    "helper": ("command-injection", '@app.get("/f")\ndef page():\n    return f(request.args["a"])\n\n\ndef f(a):\n    return subprocess.getoutput("echo " + a)\n'),
    "exists": ("path-traversal", '@app.get("/f")\ndef f():\n    return str(os.path.exists("files/" + request.args["a"]))\n'),
    "upload": ("path-traversal", '@app.post("/f")\ndef f():\n    up = request.files["doc"]\n    up.save("files/" + up.filename)\n    return "ok"\n'),
    "checked_kind": ("command-injection", '''@app.get("/f")
def f():
    if request.args["kind"] not in ("csv", "pdf"):
        abort(400)
    return os.popen("echo " + request.args["name"]).read()
'''),
    "raw_query": ("cross-site-scripting", '''@app.get("/f")
def f():
    from urllib.parse import unquote
    return "<p>" + unquote(request.query_string.decode().split("name=")[-1])
'''),
}
SAFE = {
    "quoted": ("command-injection", '@app.get("/f")\ndef f():\n    import shlex\n    return os.popen("echo " + shlex.quote(request.args["a"])).read()\n'),
    "bound": ("sql-injection", '@app.get("/f")\ndef f():\n    return str(sqlite3.connect(":memory:").execute("SELECT ?", [request.args["a"]]).fetchall())\n'),
    "template": ("cross-site-scripting", '@app.get("/f")\ndef f():\n    return render_template_string("<p>{{ a }}</p>", a=request.args["a"])\n'),
    "plain_text": ("cross-site-scripting", '@app.get("/f")\ndef f():\n    return Response(request.args["a"], content_type="text/plain")\n'),
    "folder": ("path-traversal", '@app.get("/f")\ndef f():\n    return send_from_directory("files", request.args["a"])\n'),
}


@pytest.mark.parametrize("name", VULNERABLE)
def test_real_bugs_are_exploited(tmp_path, name):
    (tmp_path / "files").mkdir()
    category, code = VULNERABLE[name]
    result = run(tmp_path, code, "f", category, line=8 if name == "checked_kind" else None)
    assert result["outcome"] == "worked", result
    assert result["request"].startswith("curl") and result["proof"]


@pytest.mark.parametrize("name", SAFE)
def test_safe_code_resists(tmp_path, name):
    (tmp_path / "files").mkdir()
    category, code = SAFE[name]
    result = run(tmp_path, code, "f", category)
    assert result["outcome"] == "blocked" and result["tried"] > 3, result


LOGIN = '''app.secret_key = "x"


@app.get("/f")
def f():
    if "user" not in session:
        return "no", 401
    return os.popen("echo " + request.args["a"]).read()


def sign_in(client):
    with client.session_transaction() as s:
        s["user"] = 1
'''


def test_code_behind_a_login_is_never_called_safe(tmp_path):
    result = run(tmp_path, LOGIN, "f", "command-injection", line=11)
    assert result["outcome"] == "unreachable" and "line 11" in result["why"]
    assert run(tmp_path, LOGIN, "f", "command-injection", line=11, login="app:sign_in")["outcome"] == "worked"


def test_a_check_on_another_input_does_not_hide_a_failed_fix(tmp_path):
    result = run(tmp_path, VULNERABLE["checked_kind"][1], "f", "command-injection", line=8)
    again = attack(tmp_path, {}, [["app.py", "f", "command-injection", None, result["start"]]])[0]
    assert result["start"] == [["args", "kind", "csv"]] and again["outcome"] == "worked"


def test_an_app_that_does_not_start_is_reported(tmp_path):
    result = run(tmp_path, "raise RuntimeError('needs a server')\n", "f", "sql-injection")
    assert result["outcome"] == "unreachable" and "needs a server" in result["why"]


def test_a_fix_can_be_proven_without_any_tests(tmp_path):
    code = '@app.get("/f")\ndef f():\n    return "<p>" + request.args["a"] + "</p>"\n'
    result = run(tmp_path, code, "f", "cross-site-scripting")
    item = {"id": "x", "path": "app.py", "function": "f", "category": "cross-site-scripting", "verdict": "real",
            "attack": result, "note": "", "reason": ""}
    fix = lambda body: {**item, "fix": {"code": f'@app.get("/f")\ndef f():\n    {body}',
                                        "imports": ["from markupsafe import escape"]}}
    good, weak, broken = verify(tmp_path, json.loads(json.dumps([
        fix('return "<p>" + str(escape(request.args["a"])) + "</p>"'),
        fix('return "<p>" + request.args["a"].replace("<script>", "") + "</p>"'),
        fix('return "blocked"')])))
    assert good["checks"]["same_answer"] is True and good["checks"]["attack_blocked_after"] is True
    assert weak["status"] == "rejected" and weak["checks"]["attack_blocked_after"] is False
    assert broken["status"] == "rejected" and broken["checks"]["same_answer"] is False
