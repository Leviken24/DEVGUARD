"""One user must not get at what belongs to another. Shared pages must not be reported."""
import pytest

from devguard.sandbox import attack
from devguard.verify import verify

START = '''
import sqlite3
from flask import *
app = Flask(__name__)
app.secret_key = "k"

def db():
    g.db = g.get("db") or sqlite3.connect("notes.db")
    return g.db

@app.teardown_appcontext
def close(_):
    if "db" in g:
        g.db.close()

with app.app_context():
    db().executescript("CREATE TABLE user (id INTEGER PRIMARY KEY, name UNIQUE, password);"
                       "CREATE TABLE note (id INTEGER PRIMARY KEY, user_id, text);")

@app.post("/register")
def register():
    try:
        db().execute("INSERT INTO user (name, password) VALUES (?, ?)", (request.form["username"], request.form["password"]))
    except sqlite3.IntegrityError:
        return "taken"
    db().commit()
    return "ok"

@app.post("/login")
def login():
    row = db().execute("SELECT id FROM user WHERE name = ? AND password = ?", (request.form["username"], request.form["password"])).fetchone()
    if row:
        session["user"] = row[0]
    return "ok"

@app.post("/add")
def add():
    if "user" not in session:
        abort(401)
    db().execute("INSERT INTO note (user_id, text) VALUES (?, ?)", (session["user"], request.form["text"]))
    db().commit()
    return "added"

@app.get("/notes")
def notes():
    rows = db().execute("SELECT text FROM note WHERE user_id = ?", (session.get("user"),))
    return "<br>".join(escape(r[0]) for r in rows)

def owned(id):
    row = db().execute("SELECT user_id, text FROM note WHERE id = ?", (id,)).fetchone()
    if not row or row[0] != session.get("user"):
        abort(404)
    return row
'''.replace("from flask import *", "from flask import *\nfrom markupsafe import escape")

LISTED = '@app.get("/all")\ndef everything():\n    return " ".join(r[0] for r in db().execute("SELECT text FROM note"))\n'
READ = '@app.get("/note/<int:id>")\ndef f(id):\n    return str(escape(db().execute("SELECT text FROM note WHERE id = ?", (id,)).fetchone()[0]))\n'
QUERY = '@app.get("/note")\ndef f():\n    return str(escape(db().execute("SELECT text FROM note WHERE id = ?", (request.args["note_id"],)).fetchone()[0]))\n'
EDIT = '''@app.post("/note/<int:id>/edit")
def f(id):
    CHECK
    db().execute("UPDATE note SET text = ? WHERE id = ?", (request.form["text"], id))
    db().commit()
    return "saved"
'''
DELETE = '''@app.post("/note/<int:id>/delete")
def f(id):
    CHECK
    db().execute("DELETE FROM note WHERE id = ?", (id,))
    db().commit()
    return "gone"
'''
LOGIN = 'session["user"]'


def run(folder, code):
    (folder / "app.py").write_text(START + code)
    return attack(folder, {}, [["app.py", "f", "broken-access-control", None]])[0]


@pytest.mark.parametrize("code, word", [
    (READ, "read"), (QUERY, "read"), (EDIT.replace("CHECK", LOGIN), "change"), (DELETE.replace("CHECK", LOGIN), "delete"),
    (LISTED + DELETE.replace("CHECK", LOGIN), "delete"),
])
def test_getting_at_someone_elses_note_is_proven(tmp_path, code, word):
    result = run(tmp_path, code)
    assert result["outcome"] == "worked" and word in result["proof"], result


@pytest.mark.parametrize("code", [
    '@app.get("/note/<int:id>")\ndef f(id):\n    return str(escape(owned(id)[1]))\n',
    EDIT.replace("CHECK", "owned(id)"), DELETE.replace("CHECK", "owned(id)"), LISTED + READ,
])
def test_checked_or_shared_notes_are_not_reported(tmp_path, code):
    assert run(tmp_path, code)["outcome"] != "worked"


def test_an_earlier_attack_on_logout_does_not_matter(tmp_path, monkeypatch):
    monkeypatch.setattr("os.cpu_count", lambda: 1)  # both in one process
    (tmp_path / "app.py").write_text(START + READ + '@app.get("/logout")\ndef a():\n    session.clear()\n    return "bye"\n')
    results = attack(tmp_path, {}, [["app.py", "a", "sql-injection", None], ["app.py", "f", "broken-access-control", None]])
    assert [r["outcome"] for r in results if r["function"] == "f"] == ["worked"]


@pytest.mark.parametrize("check, status", [
    ("owned(id)", "proven"), ("abort(404)", "rejected"), ('session["user"]', "rejected"),
])
def test_a_fix_must_stop_the_other_user_and_still_let_the_owner_in(tmp_path, check, status):
    code = DELETE.replace("CHECK", LOGIN)
    found = run(tmp_path, code)
    item = {"id": "x", "path": "app.py", "line": 1, "function": "f", "category": "broken-access-control", "cwe": "CWE-639",
            "message": "", "tools": ["attack"], "attack": found, "verdict": "real", "reason": "", "note": "",
            "fix": {"code": DELETE.replace("CHECK", check), "imports": []}}
    assert verify(tmp_path, [item])[0]["status"] == status
