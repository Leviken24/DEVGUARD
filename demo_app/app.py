"""A small shop app that is DELIBERATELY VULNERABLE. Never deploy it.

Ten routes contain a real bug. Five look similar but are safe.
The answer key is in ground_truth.json, so nothing here gives it away.
"""
import os
import shlex
import sqlite3
import subprocess
from pathlib import Path

from flask import Blueprint, Flask, abort, current_app, jsonify, request
from werkzeug.utils import secure_filename

from demo_app.more import more

bp = Blueprint("shop", __name__)

SORTABLE = {"name", "price"}
TABLES = {"people": "users", "items": "products"}


def db():
    return sqlite3.connect(Path(current_app.config["DATA_DIR"]) / "shop.db")


def folder(name):
    return os.path.join(current_app.config["DATA_DIR"], name)


# --- database routes ---------------------------------------------------------


@bp.get("/user")
def find_user():
    name = request.args.get("name", "")
    rows = db().execute(f"SELECT name, email FROM users WHERE name = '{name}'").fetchall()
    return jsonify(rows)


@bp.post("/login")
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    query = "SELECT name FROM users WHERE name = '" + username + "' AND password = '" + password + "'"
    row = db().execute(query).fetchone()
    if row is None:
        abort(401)
    return jsonify({"welcome": row[0]})


@bp.get("/search")
def search_products():
    term = request.args.get("q", "")
    query = "SELECT name, price FROM products WHERE name LIKE '%{}%' ORDER BY name".format(term)
    return jsonify(db().execute(query).fetchall())


@bp.get("/order")
def get_order():
    order_id = request.args.get("id", "0")
    rows = db().execute("SELECT id, item FROM orders WHERE id = " + order_id).fetchall()
    return jsonify(rows)


@bp.get("/products")
def list_products():
    sort = request.args.get("sort", "name")
    if sort not in SORTABLE:
        abort(400)
    rows = db().execute(f"SELECT name, price FROM products ORDER BY {sort}").fetchall()
    return jsonify(rows)


@bp.get("/count")
def count_rows():
    table = TABLES.get(request.args.get("kind", ""))
    if table is None:
        abort(404)
    total = db().execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
    return jsonify({"count": total})


# --- system command routes ---------------------------------------------------


@bp.get("/ping")
def ping():
    host = request.args.get("host", "")
    output = subprocess.check_output(f"echo PING {host}", shell=True, text=True)
    return output


@bp.get("/banner")
def banner():
    text = request.args.get("text", "")
    return os.popen("echo " + text).read()


@bp.get("/lines")
def count_lines():
    name = request.args.get("file", "")
    result = subprocess.run(
        "wc -l %s" % name, shell=True, text=True, capture_output=True, cwd=folder("files")
    )
    return result.stdout


@bp.get("/greet")
def greet():
    name = shlex.quote(request.args.get("name", ""))
    return subprocess.check_output(f"echo Hello {name}", shell=True, text=True)


# --- file routes -------------------------------------------------------------


@bp.get("/download")
def download():
    name = request.args.get("name", "")
    with open(os.path.join(folder("files"), name)) as handle:
        return handle.read()


@bp.get("/log")
def view_log():
    name = request.args.get("name", "")
    path = folder("logs") + "/" + name
    if not os.path.exists(path):
        abort(404)
    with open(path) as handle:
        return handle.read()


@bp.get("/note")
def read_note():
    name = request.args.get("name", "")
    return Path(folder("notes"), name).read_text()


@bp.get("/avatar")
def avatar():
    base = Path(folder("files")).resolve()
    target = (base / request.args.get("name", "")).resolve()
    if not target.is_relative_to(base):
        abort(403)
    with open(target) as handle:
        return handle.read()


@bp.get("/report")
def report():
    name = secure_filename(request.args.get("name", ""))
    with open(os.path.join(folder("files"), name)) as handle:
        return handle.read()


def create_app(data_dir):
    app = Flask(__name__)
    app.config["DATA_DIR"] = str(data_dir)
    app.config["SIGNING_KEY"] = os.urandom(32)
    app.register_blueprint(bp)
    app.register_blueprint(more)
    return app
