"""Get an app ready to be attacked: create its tables, sign up, log in and save a little data.

Works on a copy of the repository, with made-up data. No setting is needed for apps that follow the
usual Flask habits. For the rest, see `app` and `login` under [attack] in .devguard.toml.
"""
import contextlib
import re
import time

NAME, EMAIL, PASSWORD = "devguard", "devguard@example.com", "Devguard-pass-1"
OTHER = {NAME: "seconduser", EMAIL: "second@example.com"}
MAX_SECONDS = 60
SIGN_UP = re.compile(r"register|registration|sign_?-?up|create_?-?(account|user)", re.I)
LOG_IN = re.compile(r"log_?-?in|sign_?-?in|authenticate", re.I)
TOKEN = re.compile(r"tokens?$", re.I)
HARMFUL = re.compile(r"delete|remove|log_?-?out|sign_?-?out|reset|password|deactivate|unregister|shutdown|"
                     r"change_?-?email|block|ban|edit|update|profile|settings|unfollow", re.I)
NOT_SEEDED = re.compile("|".join(p.pattern for p in (HARMFUL, LOG_IN, SIGN_UP)), re.I)
TABLES = re.compile(r"(init|create|setup)[-_]?(db|database|tables)", re.I)
CONFIRMED = re.compile(r"(is_|email_)*(confirmed|verified|active|activated|enabled|approved)", re.I)
# Things a session holds for a visitor who is not logged in.
VISITOR = {"_flashes", "_fresh", "_id", "_permanent", "csrf_token", "next", "_csrf_token"}


def cookies(client):
    """Everything in the client's cookie jar. Werkzeug changed how it is stored in 2.3."""
    return dict(client._cookies) if hasattr(client, "_cookies") else list(client.cookie_jar)


def set_cookies(client, saved):
    if hasattr(client, "_cookies"):
        client._cookies = dict(saved)
        return
    client.cookie_jar.clear()
    for cookie in saved:
        client.cookie_jar.set_cookie(cookie)


def add_cookie(client, key, value):
    client.set_cookie(*(() if hasattr(client, "_cookies") else ("localhost",)), key, value)


def guess(key):
    """A likely value for an input, from its name."""
    if re.search(r"pass|pwd|confirm|repeat", key, re.I):
        return PASSWORD
    if re.search(r"e-?mail", key, re.I):
        return EMAIL
    return NAME if re.search(r"user|name|login|identif", key, re.I) else "1"


def create_tables(app):
    extension = app.extensions.get("sqlalchemy")
    database = extension if hasattr(extension, "create_all") else getattr(extension, "db", None)
    if database is not None:
        with contextlib.suppress(Exception), app.app_context():
            database.create_all()
    for name in list(app.cli.commands):
        if TABLES.fullmatch(name):
            with contextlib.suppress(Exception):
                with app.app_context():
                    app.test_cli_runner().invoke(args=[name])
    return database


def _confirm(app, database):
    """Do what the link in a confirmation email would do."""
    if database is None:
        return
    with contextlib.suppress(Exception), app.app_context():
        for table in database.metadata.tables.values():
            for column in table.columns:
                if CONFIRMED.fullmatch(column.name) and str(column.type).upper() == "BOOLEAN":
                    database.session.execute(table.update().values({column.name: True}))
        database.session.commit()


def _signed_in(client, response):
    with contextlib.suppress(Exception), client.session_transaction() as session:
        if set(session) - VISITOR:
            return True
    cookies = response.headers.getlist("Set-Cookie") if response is not None else []
    return any(re.match(r"[^=]*(token|auth|jwt)[^=]*=[^;]{8,}", c, re.I) for c in cookies)


def _token(response):
    data = response.get_json(silent=True) if response is not None and response.status_code < 300 else None
    if isinstance(data, dict):
        return next((v for k, v in data.items() if "token" in k.lower() and isinstance(v, str)), None)
    return None


def prepare(app, sender):
    """A client that is signed in, or None. `sender` is an Attacker that sends ordinary requests."""
    mail = app.extensions.get("mail")
    if mail is not None:
        with contextlib.suppress(Exception):
            mail.suppress = True
    client = sign_in(app, sender, create_tables(app))
    # Pages such as "edit post 1" need a post 1.
    stop = time.monotonic() + MAX_SECONDS
    for rule in list(app.url_map.iter_rules()) if client else ():
        if time.monotonic() > stop:
            break
        if "POST" in rule.methods and not HARMFUL.search(f"{rule.endpoint} {rule.rule}") \
                and not LOG_IN.search(rule.endpoint) and not SIGN_UP.search(rule.endpoint):
            sender.discover(rule, "POST", {})
    return client


def sign_in(app, sender, database=None, person=None):
    """Make an account and log in. `person` replaces the usual name and email."""
    stop, person = time.monotonic() + MAX_SECONDS, person or {}

    def pages(pattern):
        return [(rule, method) for rule in app.url_map.iter_rules() for method in ("POST", "GET")
                if method in rule.methods and not rule.arguments
                and pattern.search(f"{rule.endpoint.split('.')[-1]} {rule.rule}")]

    def fill(rule, method):
        """Send the form the way a person would. Returns (inputs, response)."""
        known = sender.discover(rule, method, {})[0]
        set_cookies(client, {})  # learning the fields may have logged in someone else
        inputs = {(kind, key): person.get(guess(key), guess(key)) for kind, key in known if kind in ("form", "json", "args") and key}
        return inputs, sender.send(method, sender.url(rule, {}), inputs)[1]

    sender.client = client = app.test_client()
    sender.email = "visitor@example.com"  # keep our own address free
    signed_in, who = False, person.get(NAME, NAME)
    for rule, method in pages(SIGN_UP):
        if method == "POST":
            response = fill(rule, method)[1]
            signed_in = signed_in or _signed_in(client, response)
    _confirm(app, database)
    for rule, method in pages(LOG_IN):
        if signed_in or method != "POST" or time.monotonic() > stop:
            break
        inputs, response = fill(rule, method)
        who = next((v for (_, key), v in inputs.items() if v in {NAME, EMAIL, *person.values()}), who)
        token = _token(response)
        if token:
            client.environ_base["HTTP_AUTHORIZATION"] = f"Bearer {token}"
        signed_in = bool(token) or _signed_in(client, response)
    if not signed_in:
        return None
    # An API next to the pages often takes the same name and password, or a token made with them.
    if "HTTP_AUTHORIZATION" not in client.environ_base:
        from werkzeug.datastructures import Authorization
        client.environ_base["HTTP_AUTHORIZATION"] = Authorization(
            "basic", {"username": who, "password": PASSWORD}).to_header()
        for rule, method in pages(TOKEN):
            token = _token(sender.send(method, sender.url(rule, {}), {})[1])
            if token:
                client.environ_base["HTTP_AUTHORIZATION"] = f"Bearer {token}"
                break
    return client
