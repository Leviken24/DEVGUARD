"""More DELIBERATELY VULNERABLE routes, for three further kinds of bug. Never deploy them.

Four contain a real bug. Three look similar but are safe. See ground_truth.json.
"""
import base64
import hashlib
import hmac
import pickle
import re

import yaml
from flask import Blueprint, abort, current_app, jsonify, render_template_string, request

more = Blueprint("more", __name__)


# --- pages -------------------------------------------------------------------


@more.get("/hello")
def hello():
    name = request.args.get("name", "")
    return f"<h1>Hello {name}</h1>"


@more.get("/comment")
def show_comment():
    text = request.args.get("text", "")
    return render_template_string("<p class='comment'>" + text + "</p>")


@more.get("/badge")
def badge():
    label = request.args.get("label", "")
    if not label.isalnum():
        abort(400)
    return "<span>%s</span>" % label


# --- calculations ------------------------------------------------------------


@more.get("/calculate")
def calculate():
    expression = request.args.get("sum", "0")
    return jsonify({"result": eval(expression)})


@more.get("/total")
def total():
    expression = request.args.get("sum", "0")
    if not re.fullmatch(r"[1-9][0-9]{0,5}(\+[1-9][0-9]{0,5}){0,9}", expression):
        abort(400)
    return jsonify({"result": eval(expression)})


# --- saved data --------------------------------------------------------------


@more.post("/settings")
def import_settings():
    settings = yaml.load(request.get_data(as_text=True), Loader=yaml.UnsafeLoader)
    return jsonify({"theme": settings["theme"]})


@more.get("/session")
def load_session():
    data = base64.b64decode(request.cookies.get("session", ""))
    signature = request.cookies.get("signature", "")
    expected = hmac.new(current_app.config["SIGNING_KEY"], data, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature):
        abort(403)
    return jsonify({"user": pickle.loads(data)["user"]})
