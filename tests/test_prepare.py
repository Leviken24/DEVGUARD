"""An app with its own database, sign-up and login is attacked without any setting."""
import sqlite3
import textwrap

import pytest

from devguard.sandbox import attack


def run(folder, code, function, category):
    (folder / "app.py").write_text(textwrap.dedent(code))
    return attack(folder, {}, [["app.py", function, category, None]])[0]


APP = '''
import os, sqlite3
from flask import Flask, g, redirect, request, session

def create_app(settings):
    os.environ["SHOP_KEY_NAME"]                       # missing on purpose
    app = Flask(__name__)
    app.secret_key = "k"
    def db():
        g.db = g.get("db") or sqlite3.connect(DATABASE)
        return g.db
    @app.cli.command("init-db")
    def init_db():
        db().executescript("DROP TABLE IF EXISTS user; CREATE TABLE user (name UNIQUE, password);"
                           "CREATE TABLE IF NOT EXISTS note (id INTEGER PRIMARY KEY, text);")
    @app.route("/register", methods=["GET", "POST"])
    def register():
        name, password = request.form["username"], request.form["password"]
        try:
            db().execute("INSERT INTO user VALUES (?, ?)", (name, password))
        except sqlite3.IntegrityError:
            return "taken"
        db().commit()
        return redirect("/login")
    @app.route("/login", methods=["POST"])
    def login():
        row = db().execute("SELECT * FROM user WHERE name = ? AND password = ?",
                           (request.form["username"], request.form["password"])).fetchone()
        if row:
            session["user"] = row[0]
        return "ok"
    @app.route("/logout", methods=["POST"])
    def logout():
        session.clear()
        return "bye"
    @app.route("/add", methods=["POST"])
    def add():
        if "user" in session:
            db().execute("INSERT INTO note (text) VALUES (?)", (request.form["text"],))
            db().commit()
        return "added"
    @app.route("/note/<int:id>/delete", methods=["POST"])
    def delete(id):
        if "user" not in session or not db().execute("SELECT 1 FROM note WHERE id = ?", (id,)).fetchone():
            return "no", 404
        db().execute("DELETE FROM note WHERE id = %d" % id)
        db().commit()
        os.system("echo " + request.form.get("why", ""))
        return "deleted"
    return app
'''


@pytest.fixture
def app():
    return APP.replace("DATABASE)", '"shop.db")')


def test_a_bug_behind_a_login_and_saved_data_is_exploited(tmp_path, app):
    result = run(tmp_path, app, "delete", "command-injection")
    assert result["outcome"] == "worked" and result["signed_in"]


def test_a_page_that_says_a_name_is_taken_is_not_a_file_leak(tmp_path, app):
    assert run(tmp_path, app, "register", "path-traversal")["outcome"] == "blocked"


def test_a_real_database_outside_the_repository_is_left_alone(tmp_path):
    outside, repo = tmp_path / "real.db", tmp_path / "repo"
    repo.mkdir()
    with sqlite3.connect(outside) as db:
        db.execute("CREATE TABLE user (name UNIQUE, password)")
        db.execute("INSERT INTO user VALUES ('real', 'person')")
    before = outside.read_bytes()
    code = APP.replace("DATABASE)", f"{str(outside)!r})")
    assert run(repo, code, "delete", "command-injection")["outcome"] == "worked"
    assert outside.read_bytes() == before


def test_the_app_cannot_reach_other_machines(tmp_path):
    code = '''
    import os, socket
    from flask import Flask, request
    app = Flask(__name__)
    @app.route("/f")
    def f():
        try:
            socket.create_connection(("192.0.2.1", 80), timeout=1)
        except ConnectionRefusedError:
            os.system("echo " + request.args.get("q", ""))
        return "x"
    '''
    assert run(tmp_path, code, "f", "command-injection")["outcome"] == "worked"
