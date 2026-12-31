"""Attack one function of a Flask app and see whether anything really happens. No AI is involved.

The app runs in this process with a test client, so nothing listens on the network. An attack only
counts when its effect is seen: a marker file appears, a planted file is opened, our words end up
outside the quotes of an SQL statement, or our tag arrives in the page. Payloads do nothing else.

This runs the target's code, so in CI it gets no secrets.
"""
import argparse
import ast
import base64
import contextlib
import gc
import importlib
import inspect
import json
import logging
import os
import pickle
import re
import shutil
import signal
import sys
import tempfile
import threading
import time
import weakref
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import quote, urlencode

from . import access
from .prepare import EMAIL, NAME, OTHER, add_cookie, cookies, prepare, set_cookies, sign_in

WORD = "dgx7"
BENIGN = "1"
HARMLESS = (BENIGN, "2.5", "ab")  # no sensible fix changes what these do
MAX_ROUTES = 150
MAX_REQUESTS = 1500
SECONDS_PER_REQUEST = 5
MAX_SECONDS = 600
CATEGORIES = ("sql-injection", "command-injection", "code-injection", "unsafe-deserialization",
              "path-traversal", "cross-site-scripting", access.CATEGORY)


class CannotAttack(RuntimeError):
    """The app or the function could not be reached, so nothing was learned."""


# --- payloads and the proof that one worked -----------------------------------


class _MakeFolder:
    def __init__(self, path):
        self.path = path

    def __reduce__(self):
        return os.mkdir, (self.path,)


def payloads(category, marker, planted):
    marker = str(marker)
    if category == "sql-injection":
        ends = ["1 OR {w}", "1' OR {w} --", '1" OR {w} --', "1') OR {w} --", "1%' OR {w} --", "{w}", "1\\' OR {w} --"]
        return [e.format(w=WORD) for e in ends]
    if category == "command-injection":
        run = f"touch {marker}"
        return [f"1; {run}", f"1 | {run}", f"$({run})", f"`{run}`", f"1'; {run}; '", f'1"; {run}; "',
                f"1\n{run}\n", f"1 & {run}", f"1 || {run}", f"1;touch${{IFS}}{marker}", run]
    if category == "code-injection":
        run = f"__import__('os').mkdir('{marker}')"
        return [run, f"'+str({run})+'", f'"+str({run})+"', f"1\n{run}", f"1;{run}", f"'\n{run}\n'",
                f"1) or ({run}", f"+({run} or 0)+", run.replace("'", '"')]
    if category == "unsafe-deserialization":
        raw = pickle.dumps(_MakeFolder(marker), 0).decode()
        coded = base64.b64encode(raw.encode()).decode()
        steps = {"py/reduce": [{"py/function": "posix.mkdir"}, {"py/tuple": [marker]}]}
        return [coded, base64.urlsafe_b64encode(raw.encode()).decode(), raw, raw.encode().hex(),
                f'!!python/object/apply:os.mkdir ["{marker}"]', f'!!python/object/new:os.mkdir ["{marker}"]',
                json.dumps(steps)]
    if category == "path-traversal":
        up = "../" * 14
        inside = str(planted).lstrip("/")
        return [up + inside, str(planted), "....//" * 14 + inside, "..././" * 14 + inside,
                quote(up + inside, safe=""), "1/" + up + inside]
    if category == "cross-site-scripting":
        return [f"<{WORD}>x", f"\"><{WORD}>", f"'><{WORD}>", f'" {WORD}="1', f"' {WORD}='1",
                f"</script><{WORD}>", f"--><{WORD}>", quote(f"<{WORD}>")]
    raise CannotAttack(f"no attacks for {category}")


def escapes_sql_quotes(sql):
    """True if our word is part of the statement itself, not inside a quoted value or comment."""
    bare = re.sub(r"'(?:[^']|'')*'|\"(?:[^\"]|\"\")*\"|`[^`]*`|--[^\n]*|/\*.*?\*/", " ", sql, flags=re.S)
    return re.search(rf"\b{WORD}\b", bare) is not None


class _Page(HTMLParser):
    hit = False

    def handle_starttag(self, tag, attrs):
        self.hit |= tag == WORD or any(name == WORD for name, _ in attrs)


def breaks_page(html):
    page = _Page()
    page.feed(html)
    return page.hit


class Watch:
    """Notes what the app does while one of our requests is running."""

    def __init__(self, planted):
        self.planted = str(planted)
        self.active = False
        self.connections = weakref.WeakSet()
        self.reset()
        sys.addaudithook(self._event)

    def reset(self):
        self.sql, self.queries, self.opened = [], [], []

    def _event(self, name, args):
        if not self.active or name not in ("open", "os.remove", "os.rename", "os.listdir", "os.scandir",
                                           "shutil.copyfile", "shutil.move", "shutil.rmtree"):
            return
        for path in args[:2]:
            if isinstance(path, bytes):
                path = os.fsdecode(path)
            if isinstance(path, (str, os.PathLike)) and self.planted in os.path.normpath(path):
                # The folders before "../" must exist, or the system would refuse the path.
                if os.path.isdir(os.path.dirname(os.fspath(path)) or "."):
                    self.opened.append(os.fspath(path))

    def let_go(self):
        """An app that forgets to close its database would keep every later request waiting."""
        for connection in list(self.connections):
            with contextlib.suppress(Exception):
                if connection.in_transaction:
                    connection.rollback()

    def query(self, sql):
        """SQLite calls this with the values filled in, so a query and its safe version look the same."""
        if self.active and re.match(r"\s*(SELECT|INSERT|UPDATE|DELETE|REPLACE|WITH)\b", sql, re.I):
            self.queries.append(" ".join(sql.split()))

    def statement(self, sql):
        if self.active:
            self.sql.append(str(sql))


def block_network():
    """The app may only talk to this machine: no real emails, payments or calls to other services."""
    def check(name, args):
        if name in ("socket.connect", "socket.sendto", "socket.getaddrinfo", "socket.gethostbyname"):
            host = args[0] if name.startswith("socket.get") else args[1]
            host = host[0] if isinstance(host, tuple) else host if name.startswith("socket.get") else None
            host = host.decode() if isinstance(host, bytes) else host
            if isinstance(host, str) and host not in ("", "localhost", "::1", "0.0.0.0", "::") \
                    and not host.startswith("127."):
                raise ConnectionRefusedError("DevGuard blocks network access during attacks")
    sys.addaudithook(check)


def watch_databases(watch, root, work):
    """Record every SQL statement. Servers that do not answer are replaced by an empty database.

    Returns (save, restore, rows) for the SQLite files, so that every attack starts from the same data."""
    import sqlite3

    class Cursor(sqlite3.Cursor):
        def execute(self, sql, *args):
            watch.statement(sql)
            return super().execute(sql, *args)

        def executemany(self, sql, *args):
            watch.statement(sql)
            return super().executemany(sql, *args)

        def executescript(self, sql):
            watch.statement(sql)
            return super().executescript(sql)

    class Connection(sqlite3.Connection):
        def cursor(self, factory=Cursor):
            return super().cursor(factory)

        def execute(self, sql, *args):
            return self.cursor().execute(sql, *args)

        def executemany(self, sql, *args):
            return self.cursor().executemany(sql, *args)

        def executescript(self, sql):
            return self.cursor().executescript(sql)

    real = sqlite3.connect

    files, first = set(), {}

    def own_copy(name):
        """A database outside the copied repository may hold real data, so use a copy of that too."""
        name = os.fsdecode(name) if isinstance(name, (bytes, os.PathLike)) else name
        if not isinstance(name, str) or name in ("", ":memory:") or name.startswith("file:"):
            return name
        path = os.path.realpath(name)
        if not any(path.startswith(str(folder) + os.sep) for folder in (root, os.path.realpath(work))):
            path, original = os.path.join(work, "db" + re.sub(r"\W", "_", path)[-150:]), path
            if os.path.exists(original) and not os.path.exists(path):
                shutil.copyfile(original, path)
        files.add(path)
        return path

    def save(saved=None):
        """Without an argument, this becomes the data that every attack starts from."""
        saved = first if saved is None else saved
        for path in files:
            with contextlib.suppress(sqlite3.Error), contextlib.closing(real(path, timeout=1)) as source:
                source.execute("BEGIN IMMEDIATE")  # fails if the app still holds the file, or else the copy hangs
                source.rollback()
                saved[path] = real(":memory:")
                source.backup(saved[path])

    def rows():
        """(file, table, row number, {column: value}) for everything the app saved."""
        for path in sorted(files):
            with contextlib.suppress(sqlite3.Error), contextlib.closing(real(path, timeout=1)) as source:
                tables = source.execute("SELECT name FROM sqlite_master WHERE type = 'table' "
                                        "AND name NOT LIKE 'sqlite_%'").fetchall()
                for (table,) in tables:
                    with contextlib.suppress(sqlite3.Error):
                        cursor = source.execute(f'SELECT rowid, * FROM "{table}" LIMIT 500')
                        names = [column[0] for column in cursor.description][1:]
                        for number, *values in cursor:
                            yield path, table, number, dict(zip(names, values))

    def restore(saved=None):
        for path, copy in (first if saved is None else saved).items():
            with contextlib.suppress(sqlite3.Error), contextlib.closing(real(path, timeout=0.1)) as target:
                target.execute("BEGIN EXCLUSIVE")
                target.rollback()
                copy.backup(target)

    def connect(*args, **kwargs):
        if args:
            args = (own_copy(args[0]), *args[1:])
        elif "database" in kwargs:
            kwargs["database"] = own_copy(kwargs["database"])
        if len(args) < 6:
            kwargs.setdefault("factory", Connection)
        connection = real(*args, **kwargs)
        connection.set_trace_callback(watch.query)
        with contextlib.suppress(TypeError):  # the app's own kind of connection may not allow it
            watch.connections.add(connection)
        return connection

    sqlite3.connect = sqlite3.dbapi2.connect = connect

    class EmptyCursor:
        description, rowcount, lastrowid = None, 0, 0

        def execute(self, sql, *args, **kwargs):
            watch.statement(sql)
            return 0

        executemany = execute

        def fetchone(self):
            return None

        def fetchall(self, *args):
            return []

        fetchmany = fetchall

        def close(self):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def __iter__(self):
            return iter(())

    class EmptyDatabase(EmptyCursor):
        def cursor(self, *args, **kwargs):
            return EmptyCursor()

        def commit(self):
            pass

        rollback = commit

    for name in ("psycopg2", "psycopg", "pymysql", "MySQLdb", "mysql.connector"):
        with contextlib.suppress(Exception):
            module = importlib.import_module(name)
            module.connect = lambda *args, **kwargs: EmptyDatabase()
    return save, restore, rows


# --- which inputs does the function read? -------------------------------------


def _from_app(root):
    """Was the request read by the app's own code, rather than by a library?"""
    frame = sys._getframe(2)
    while frame and frame.f_code.co_filename == __file__:
        frame = frame.f_back
    name = frame.f_code.co_filename if frame else ""
    return name.startswith(str(root)) and "site-packages" not in name


def recording_request(base, seen, root):
    """A request class that notes every input the app asks for, present or not."""
    from werkzeug.datastructures import ImmutableMultiDict

    def recorder(kind, parent):
        class Recorder(parent):
            def _note(self, key):
                if isinstance(key, str) and (kind not in ("header", "cookie") or _from_app(root)):
                    seen.add((kind, key))

            def get(self, key, *args, **kwargs):
                self._note(key)
                return super().get(key, *args, **kwargs)

            def getlist(self, key, *args, **kwargs):
                self._note(key)
                return super().getlist(key, *args, **kwargs) if hasattr(parent, "getlist") else []

            def get_all(self, key, *args, **kwargs):
                return self.getlist(key)

            def __getitem__(self, key, *args, **kwargs):  # older Werkzeug passes one more argument
                self._note(key)
                return super().__getitem__(key, *args, **kwargs)

            def __contains__(self, key):
                self._note(key)
                return super().__contains__(key)

            def _names(self):
                if _from_app(root):
                    seen.add((kind + "-name", ""))

            def __iter__(self):
                self._names()
                return super().__iter__()

            def keys(self):
                self._names()
                return super().keys()

            def items(self, *args, **kwargs):
                self._names()
                return super().items(*args, **kwargs)

            def to_dict(self, *args, **kwargs):
                self._names()
                return super().to_dict(*args, **kwargs)

        return Recorder

    Args, Form, Cookie = (recorder(k, ImmutableMultiDict) for k in ("args", "form", "cookie"))
    Json = recorder("json", dict)

    class Request(base):
        def _parts(self, name, cls):
            cache = self.__dict__.setdefault("_devguard", {})
            if name not in cache:
                cache[name] = cls(getattr(super(Request, self), name))
            return cache[name]

        args = property(lambda self: self._parts("args", Args))
        form = property(lambda self: self._parts("form", Form))
        cookies = property(lambda self: self._parts("cookies", Cookie))

        @property
        def headers(self):
            return self.__dict__["headers"]

        @headers.setter
        def headers(self, value):
            value.__class__ = recorder("header", type(value))
            self.__dict__["headers"] = value

        @property
        def query_string(self):
            if _from_app(root):
                seen.add(("query", ""))
            return self.__dict__["query_string"]

        @query_string.setter
        def query_string(self, value):
            self.__dict__["query_string"] = value

        @property
        def files(self):
            files = super().files
            files.__class__ = recorder("file", type(files))
            return files

        def get_data(self, *args, **kwargs):
            if _from_app(root):
                seen.add(("body", ""))
            return super().get_data(*args, **kwargs)

        @property
        def data(self):
            if _from_app(root):
                seen.add(("body", ""))
            return super().data

        def get_json(self, *args, **kwargs):
            if _from_app(root):
                seen.add(("json", ""))
            value = super().get_json(*args, **kwargs)
            return Json(value) if isinstance(value, dict) else value

        json = property(lambda self: self.get_json())

    return Request


# --- finding and driving the app ------------------------------------------------


def _load(root, spec):
    module, _, name = spec.partition(":")
    value = importlib.import_module(module)
    for part in (name or "app").split("."):
        value = getattr(value, part)
    return value


def find_app(root, spec=None):
    from flask import Flask

    def ready(value):
        if isinstance(value, Flask):
            return value
        needed = [p for p in inspect.signature(value).parameters.values()
                  if p.default is p.empty and p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)]
        if len(needed) != 1:
            return value()
        # create_app(config) usually takes the name of a configuration, or its class.
        choices = ["testing", "test", "development", "dev", "default"]
        with contextlib.suppress(Exception):
            settings = vars(importlib.import_module("config"))
            choices += [settings[n] for n in ("TestingConfig", "TestConfig", "DevelopmentConfig", "Config") if n in settings]
        for choice in choices:
            with contextlib.suppress(Exception):
                return value(choice)
        return value(None)

    def patiently(start):
        """Some apps stop when a setting is missing from the environment, so give it a made-up one."""
        for _ in range(20):
            try:
                return start()
            except KeyError as exc:
                name = exc.args[0] if exc.args else None
                if not isinstance(name, str) or not re.fullmatch(r"[A-Z][A-Z0-9_]+", name) or name in os.environ:
                    raise
                os.environ[name] = ("sqlite:///devguard.db" if re.search("DATABASE|DB_UR", name) else
                                    "localhost" if re.search("HOST|SERVER", name) else "1")
                for module in [n for n, m in sys.modules.items() if n != "__main__" and
                               (getattr(m, "__file__", None) or "").startswith(str(root) + os.sep)]:
                    del sys.modules[module]
        return start()

    sys.path.insert(0, str(root))
    if spec:
        app = patiently(lambda: ready(_load(root, spec)))
        if not isinstance(app, Flask):
            raise CannotAttack(f"{spec} is not a Flask app")
        return app

    def start(name):
        module = importlib.import_module(name)
        found = [v for v in vars(module).values() if isinstance(v, Flask)]
        makers = [getattr(module, n) for n in ("create_app", "make_app", "get_app", "app_factory")
                  if callable(getattr(module, n, None))]
        return found[0] if found else ready(makers[0]) if makers else None

    problems = []
    skip = {"tests", "test", "site-packages", "venv", ".venv", "node_modules", "build", "dist"}
    files = [p for p in root.rglob("*.py") if not skip & set(p.relative_to(root).parts)
             and re.search(r"\b(Flask|create_app)\(", p.read_text(encoding="utf-8", errors="replace"))]
    for path in sorted(files, key=lambda p: (len(p.parts), p.name != "app.py", str(p)))[:8]:
        parts = path.relative_to(root).with_suffix("").parts
        if parts[-1] == "__init__":
            parts = parts[:-1]
        # First as a module of the repository, then the way "python app.py" would see it.
        for folder, name in ((root, ".".join(parts)), (path.parent, path.stem)):
            if not name or name == "__init__":
                continue
            try:
                os.chdir(folder)
                if str(folder) not in sys.path:
                    sys.path.insert(0, str(folder))
                app = patiently(lambda: start(name))
                if app is not None and len(list(app.url_map.iter_rules())) > 1:
                    return app
                problems.append(f"{name}: no routes")
            except (Exception, SystemExit) as exc:
                problems.append(f"{name}: {type(exc).__name__}: {exc}")
    raise CannotAttack("no Flask app could be started" + (f" ({'; '.join(problems)[:300]})" if problems else ""))


class _TooSlow(BaseException):
    pass


@contextlib.contextmanager
def _time_limit(seconds):
    usable = hasattr(signal, "SIGALRM") and threading.current_thread() is threading.main_thread()
    if usable:
        def stop(*_):
            raise _TooSlow
        signal.signal(signal.SIGALRM, stop)
        signal.alarm(seconds)
    try:
        yield
    finally:
        if usable:
            signal.alarm(0)


def describe(method, url, inputs):
    """The request as a curl command, so a person can repeat it."""
    parts, query = ["curl -g --path-as-is"], {}
    if method != "GET":
        parts.append(f"-X {method}")
    q = lambda text: "'" + str(text).replace("'", "'\\''") + "'"
    for (kind, key), value in inputs.items():
        if kind == "args":
            query[key] = value
        elif kind == "form":
            parts.append(f"--data-urlencode {q(key + '=' + value)}")
        elif kind == "cookie":
            parts.append(f"-b {q(key + '=' + quote(value))}")
        elif kind == "header":
            parts.append(f"-H {q(key + ': ' + value)}")
        elif kind == "body":
            parts.append(f"--data-binary {q(value)}")
        elif kind == "file":
            parts.append(f"-F {q(key + '=@file;filename=' + value)}")
        elif kind == "query":
            query = None
            url += "?" + quote(value, safe="=&")
    json_body = {k: v for (kind, k), v in inputs.items() if kind == "json" and k}
    if json_body:
        parts.append(f"-H 'Content-Type: application/json' -d {q(json.dumps(json_body))}")
    if query:
        url += "?" + urlencode(query)
    return " ".join(parts + [q("http://localhost:5000" + url)])


class Attacker:
    def __init__(self, root, path, function, category, app, work, line=None, start=None, client=None):
        self.root, self.category, self.app = Path(root), category, app
        self.file, self.function = str(Path(root) / path), function
        self.marker, self.planted = Path(work) / "ran", Path(work) / "dgplanted1"
        self.planted.write_text("planted by DevGuard\n")
        self.watch, self.seen, self.sent = None, set(), 0
        self.line, self.lines = line, set()
        # Input values that get past the function's own checks, such as kind=csv.
        self.start = {(kind, key): value for kind, key, value in start or []}
        self.client, self.email = client, EMAIL
        self.touched = set()  # every line that ever ran
        self.restore = lambda: None
        self.ids = {}  # what to put in the address, when it is known which item to open
        from flask import got_request_exception
        got_request_exception.connect(self._crashed, app)
        app.request_class = recording_request(app.request_class, self.seen, root)

    def _crashed(self, app, exception, **_):
        self.crash = f"the function crashed with {type(exception).__name__}: {exception}"

    def start_watching(self, watch):
        self.watch = watch
        self.watch.planted = str(self.planted)

    def send(self, method, url, inputs):
        """Returns (did the function run, response or None)."""
        groups = {}
        for (kind, key), value in inputs.items():
            groups.setdefault(kind, {})[key] = value
        kwargs = {"method": method, "query_string": groups.get("args"), "headers": dict(groups.get("header", {}))}
        if "query" in groups:
            kwargs["query_string"] = quote(groups["query"][""], safe="=&")
        if "file" in groups:
            import io
            kwargs["data"] = {**groups.get("form", {}),
                              **{k: (io.BytesIO(v.encode()), v) for k, v in groups["file"].items()}}
        elif "form" in groups:
            kwargs["data"] = groups["form"]
        elif "json" in groups:
            whole = groups["json"].get("")
            kwargs["json"] = whole if whole not in (None, BENIGN) else {k: v for k, v in groups["json"].items() if k}
        elif "body" in groups:
            kwargs["data"] = groups["body"][""]
        client = self.client or self.app.test_client()
        before = cookies(client)
        for key, value in groups.get("cookie", {}).items():
            add_cookie(client, key, quote(value, safe="") if re.search(r"[^\x20-\x7e]", value) else value)

        ran = False

        def trace_line(frame, event, _):
            self.lines.add(frame.f_lineno)
            return trace_line

        def trace(frame, event, _):
            nonlocal ran
            if frame.f_code.co_name == self.function and os.path.realpath(frame.f_code.co_filename) == self.file:
                ran = True
                return trace_line
            return None

        self.sent += 1
        self.crash = ""
        self.watch.reset()
        response = None
        try:
            with _time_limit(SECONDS_PER_REQUEST):
                self.watch.active = True
                sys.settrace(trace)
                response = client.open(url, **kwargs)
                response.get_data()
        except (Exception, SystemExit, _TooSlow):
            pass  # The app crashed on our input. Whatever it did before that still counts.
        finally:
            sys.settrace(None)
            self.watch.active = False
            self.watch.let_go()
            if groups.get("cookie"):
                set_cookies(client, before)
        return ran, response

    def answer(self, method, url, inputs):
        """[status, page or reason for the crash, SQL that ran]"""
        response = self.send(method, url, inputs)[1]
        if response is None:
            return None
        text = self.crash if response.status_code == 500 and self.crash else response.get_data(as_text=True)
        return [response.status_code, text, self.watch.queries[:20]]

    def proof(self, response):
        if self.category == "sql-injection":
            for sql in self.watch.sql:
                if escapes_sql_quotes(sql):
                    return "our text became part of the SQL statement: " + " ".join(sql.split())[:200]
        elif self.category == "path-traversal":
            if self.watch.opened:
                return "the app opened a file outside its folder"
        elif self.category == "cross-site-scripting":
            if response is not None and "html" in (response.content_type or "") \
                    and breaks_page(response.get_data(as_text=True)):
                return "our HTML tag arrived in the page unescaped"
        elif self.marker.exists():
            os.rmdir(self.marker) if self.marker.is_dir() else self.marker.unlink()
            return "our command ran on the server" if self.category == "command-injection" \
                else "our Python code ran on the server"
        return None

    def reveals_files(self, method, url_for, inputs_for):
        """Does the page tell a file outside the folder that exists from one that does not?

        Some code only checks a path, or hides the error, so no file is ever opened."""
        pages = []
        # Twice each: "this name is taken" also differs between a first and a second request.
        for name in ("dgplanted1", "dgplanted0") * 2:
            swap = lambda value: value.replace("dgplanted1", name) if isinstance(value, str) else value
            url = url_for(swap)
            ran, response = self.send(method, url, inputs_for(swap)) if url else (False, None)
            if not ran or response is None:
                return False
            pages.append((response.status_code, re.sub("dgplanted[01]", "", response.get_data(as_text=True))))
        return pages[0] == pages[2] != pages[1] == pages[3]

    def routes(self, direct_only=False):
        """Routes that may run the function: the ones it handles itself, or else all of them."""
        direct, others = [], []
        for rule in self.app.url_map.iter_rules():
            view = inspect.unwrap(self.app.view_functions.get(rule.endpoint, lambda: None))
            view_class = getattr(view, "view_class", None)
            code = getattr(getattr(view_class, self.function, None) if view_class else view, "__code__", None)
            hit = code and code.co_name == self.function and os.path.realpath(code.co_filename) == self.file
            for method in sorted((rule.methods or {"GET"}) - {"OPTIONS", "HEAD"}):
                (direct if hit else others).append((rule, method))
        if direct_only:
            return direct
        return direct or [r for r in others if r[0].endpoint != "static"][:MAX_ROUTES]

    def url(self, rule, values):
        """The rule's address with these values, or None if the route would not accept them."""
        adapter = self.app.url_map.bind("localhost")
        filled = {}
        for name in rule.arguments:
            converter = type(rule._converters[name]).__name__
            number = converter in ("IntegerConverter", "FloatConverter")
            own_page = self.client and re.search(r"user|login|name|recipient|member|handle", name, re.I)
            filled[name] = values.get(name, self.ids[name] if name in self.ids else 1 if number else NAME if own_page else BENIGN)
            if number and name in values:
                return None
        with contextlib.suppress(Exception):
            return adapter.build(rule.endpoint, {**(rule.defaults or {}), **filled}, method=None)
        return None

    def constants(self):
        """Words in the function that may be the name of an input, for code that parses requests by hand."""
        try:
            tree = ast.parse(Path(self.file).read_text(encoding="utf-8"))
        except (OSError, SyntaxError):
            return []
        words = []
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == self.function:
                for part in ast.walk(node):
                    if isinstance(part, ast.Constant) and isinstance(part.value, str):
                        match = re.fullmatch(r"[?&]?([A-Za-z_][\w-]{0,40})=?", part.value)
                        if match and match[1] not in words:
                            words.append(match[1])
        return words[:12]

    def discover(self, rule, method, start):
        """Send harmless requests until the app stops asking for new inputs."""
        known, reached, response = dict(start), False, None
        for turn in range(8):
            self.seen.clear()
            url = self.url(rule, {})
            if url is None:
                return {}, False, None
            ran, response = self.send(method, url, {k: v for k, v in known.items() if not k[0].endswith("-name")})
            reached |= ran
            new = {k: self.email if "email" in k[1].lower() else BENIGN for k in self.seen if k not in known}
            kinds = {kind for kind, _ in [*known, *new]}
            if not new and method != "GET" and not kinds & {"form", "json", "body", "file"}:
                new = {("form", "dg"): BENIGN}  # form libraries only look at a form that is not empty
            if not new:
                break
            known.update(new)
        if any(kind == "form" and key != "dg" for kind, key in known):
            known.pop(("form", "dg"), None)
        return known, reached, response

    def attempts(self, rule, method, known):
        """Every request to try, as (path values, inputs)."""
        plain = {k: v for k, v in known.items() if not k[0].endswith("-name") and k[0] != "query"}
        words = self.constants()
        for payload in payloads(self.category, self.marker, self.planted):
            for name in rule.arguments:
                yield {name: payload}, plain
            for slot in known:
                kind = slot[0].removesuffix("-name")
                if slot[0].endswith("-name"):
                    # The app loops over the names of its inputs, so the attack goes in the name.
                    for value in words[:6] + [BENIGN]:
                        yield {}, {**plain, (kind, payload): value}
                elif kind == "query":
                    for word in words:
                        yield {}, {("query", ""): f"{word}={payload}", **{k: v for k, v in plain.items() if k[0] != "args"}}
                elif kind != "header" or "\n" not in payload:
                    yield {}, {**plain, slot: payload}
            if len(plain) > 1:
                yield {}, {k: payload for k in plain if k[0] != "header" or "\n" not in payload}

    def run(self, already=frozenset()):
        """`already`: lines that an earlier run touched. Without any new line, None is returned."""
        targets = []
        for rule, method in self.routes():
            known, reached, response = self.discover(rule, method, self.start)
            if reached:
                targets.append((rule, method, known, response))
        if not targets:
            raise CannotAttack("no request reached this function")
        self.touched |= self.lines
        if already and not self.touched - already:
            return None
        # From here on, only complete requests and attacks count as reaching the flagged line.
        self.lines.clear()
        normal = []
        for rule, method, known, _ in targets:
            plain = {k: v for k, v in known.items() if not k[0].endswith("-name")}
            samples = [(f"with {text}", {k: text for k in plain}) for text in HARMLESS] + [("without input", {})]
            for name, inputs in samples:
                self.restore()
                pages = [self.answer(method, self.url(rule, {}), inputs) for _ in range(2)]
                # Only an answer that is the same every time can show that a fix kept it.
                normal.append([f"{method} {rule.rule} {name}", pages[0] if pages[0] and pages[0] == pages[1] else None])
        found = self.try_payloads(targets)
        self.touched |= self.lines
        if not found.get("proof") and self.line and not self.lines & self.statement_lines():
            # A check on another input may have stopped every attack, so go on from inputs that pass it.
            passing = self.known_words(targets)
            if not passing:
                raise CannotAttack(f"no request got as far as line {self.line}, "
                                   "perhaps because it needs a login or saved data")
            target, word = passing
            more = self.try_payloads([target])
            found = {**more, "tried": found["tried"] + more["tried"], "start": [word]}
        if not found["tried"]:
            raise CannotAttack("this function read no input that could be attacked, or stopped before it did")
        return {"outcome": "worked" if found.get("proof") else "blocked", "normal": normal, **found}

    def try_payloads(self, targets):
        tried = 0
        for rule, method, known, _ in targets:
            for values, inputs in self.attempts(rule, method, known):
                if self.sent >= MAX_REQUESTS:
                    break
                url = self.url(rule, values)
                if url is None:
                    continue
                self.restore()  # an earlier request may have deleted what this page needs
                ran, response = self.send(method, url, inputs)
                tried += ran
                proof = self.proof(response)
                if not proof and ran and self.category == "path-traversal" and self.reveals_files(
                        method, lambda swap: self.url(rule, {k: swap(v) for k, v in values.items()}),
                        lambda swap: {(kind, swap(key)): swap(v) for (kind, key), v in inputs.items()}):
                    proof = "the page reveals which files exist outside its folder"
                if proof and ran:
                    text = describe(method, url, inputs)
                    return {"tried": tried, "proof": proof,
                            "request": text.replace(str(self.marker), "/tmp/devguard-was-here")
                                           .replace(quote(str(self.marker), safe=""), "%2Ftmp%2Fdevguard-was-here")
                                           .replace(str(self.planted), "/etc/passwd")
                                           .replace(quote(str(self.planted), safe=""), "%2Fetc%2Fpasswd")}
        return {"tried": tried}

    def known_words(self, targets):
        """Some inputs must be one of a few words. Try the words in this file to get past that check."""
        tree = ast.parse(Path(self.file).read_text(encoding="utf-8"))
        words = {n.value: None for n in ast.walk(tree) if isinstance(n, ast.Constant)
                 and isinstance(n.value, str) and re.fullmatch(r"[\w.-]{1,30}", n.value)}
        for rule, method, known, _ in targets:
            plain = {k: v for k, v in known.items() if not k[0].endswith("-name")}
            for slot in plain:
                for word in list(words)[:60]:
                    self.send(method, self.url(rule, {}), {**plain, slot: word})
                    if self.lines & self.statement_lines():
                        known = self.discover(rule, method, {**known, slot: word})[0]
                        return (rule, method, known, None), [*slot, word]
        return None

    def statement_lines(self):
        """All lines of the statement that the scanners pointed at."""
        spans = [(n.lineno, n.end_lineno) for n in ast.walk(ast.parse(Path(self.file).read_text(encoding="utf-8")))
                 if isinstance(n, ast.stmt) and n.lineno <= self.line <= n.end_lineno]
        start, end = min(spans, key=lambda s: s[1] - s[0], default=(self.line, self.line))
        return set(range(start, end + 1))


def view_functions(app, root, files):
    """(path, function, line) of every function in these files that answers a request itself."""
    found = {}
    for rule in app.url_map.iter_rules():
        view = inspect.unwrap(app.view_functions.get(rule.endpoint, lambda: None))
        view_class = getattr(view, "view_class", None)
        for code in [getattr(v, "__code__", None) for v in (
                [getattr(view_class, m.lower(), None) for m in rule.methods or ()] if view_class else [view])]:
            path = os.path.realpath(code.co_filename) if code else ""
            if path.startswith(str(root) + os.sep):
                path = Path(path).relative_to(root).as_posix()
                if path in files:
                    found[path, code.co_name] = code.co_firstlineno
    return [(path, name, line) for (path, name), line in found.items()]


def attack(root, targets=(), files=(), app_spec=None, login_spec=None, share=(0, 1)):
    """Attack each [path, function, category, line, start], and every other view function in `files`.

    `share` is (number, how many): with several processes, each takes some of the functions.

    Changes the process and the app's data, so run it in its own process, on a copy."""
    root = Path(root).resolve()
    os.chdir(root)
    targets = [(*t, None, None)[:5] for t in targets]
    results = []
    with tempfile.TemporaryDirectory(prefix="dg") as work:
        watch = Watch(Path(work) / "dgplanted1")
        try:
            block_network()
            save, restore, rows = watch_databases(watch, root, work)
            app = find_app(root, app_spec)
            login = _load(root, login_spec) if login_spec else None
        except (Exception, SystemExit) as exc:
            reason = str(exc) or type(exc).__name__
            return [_result(t, {"outcome": "unreachable", "why": reason[:400]}) for t in targets]
        app.config["WTF_CSRF_ENABLED"] = False  # stops other websites, not an attacker with an own account
        base, client, current = app.request_class, None, None
        try:
            if login:
                client = app.test_client()
                login(client)
            else:
                sender = Attacker(root, ".", "", None, app, work)
                sender.start_watching(watch)
                client = prepare(app, sender)
        except (Exception, SystemExit) as exc:
            if login:
                return [_result(t, {"outcome": "unreachable", "why": f"the login function failed: {exc}"[:400]})
                        for t in targets]
        app.request_class = base
        if not client:
            app.config["LOGIN_DISABLED"] = True  # ask Flask-Login to stand aside
        save()
        signed_in = cookies(client) if client else None
        guard = None  # the second account, made only when it is needed

        def send_as(user, function=None):
            app.request_class = base
            sender = Attacker(root, current[0] if function else ".", function or "", None, app, work, client=user)
            sender.start_watching(watch)
            return sender

        def check_access(function):
            nonlocal guard
            if not client:
                raise CannotAttack("this needs two accounts, and DevGuard could not sign up")
            if guard is None:
                restore()
                set_cookies(client, signed_in)  # earlier attacks may have logged it out
                sender = send_as(None)
                other = sign_in(app, sender, person=OTHER)
                guard = other and access.Access(
                    app, client, other, send_as, rows, lambda: snapshot(save))
                guard = guard or False
            if not guard:
                raise CannotAttack("this needs two accounts, and DevGuard could only make one")
            return guard.check(function, restore, describe)
        given = {t[:3] for t in targets}
        views = view_functions(app, root, files)
        starts = {(path, function): line for path, function, line in views}
        targets += [(path, function, category, None, None) for path, function, _ in views
                    for category in CATEGORIES if (path, function, category) not in given]
        functions = list(dict.fromkeys(t[:2] for t in targets))
        mine = set(functions[share[0]::share[1]])
        targets = [t for t in targets if t[:2] in mine]
        stop = time.monotonic() + MAX_SECONDS
        for path, function, category, line, start in targets:
            result, touched, current = None, frozenset(), (path, function)
            if category == access.CATEGORY:
                gc.collect()
                restore()
                try:
                    if time.monotonic() > stop:
                        raise CannotAttack("the time for attacks ran out")
                    result = check_access(function)
                except (Exception, SystemExit) as exc:
                    result = {"outcome": "unreachable", "why": (str(exc) or type(exc).__name__)[:400]}
                results.append(_result((path, function, category),
                                       {**result, "line": line or starts.get((path, function))}))
                continue
            # First as a visitor, then signed in if that gets any further.
            for user in [None, client] if client else [None]:
                app.request_class = base
                gc.collect()  # closes connections the app forgot about
                restore()
                if user:
                    set_cookies(user, signed_in)
                try:
                    if time.monotonic() > stop:
                        raise CannotAttack("the time for attacks ran out")
                    attacker = Attacker(root, path, function, category, app, work, line, start, user)
                    attacker.start_watching(watch)
                    attacker.restore = restore
                    latest = attacker.run(touched)
                except (Exception, SystemExit) as exc:
                    latest = {"outcome": "unreachable", "why": (str(exc) or type(exc).__name__)[:400]}
                touched = frozenset(attacker.touched)
                if user and latest and latest["outcome"] != "unreachable":
                    latest["signed_in"] = True
                    latest["normal"] = [[f"{name}, signed in", page] for name, page in latest["normal"]] \
                        + (result.get("normal") or [])
                if latest and (not result or latest["outcome"] != "unreachable"
                               or result["outcome"] == "unreachable" and attacker.touched):
                    result = latest
                if result["outcome"] == "worked":
                    break
            results.append(_result((path, function, category), {**result, "line": line or starts.get((path, function))}))
    return results


def snapshot(save):
    saved = {}
    save(saved)
    return saved


def _result(target, result):
    return {"path": target[0], "function": target[1], "category": target[2], **result}


def main(argv=None):
    parser = argparse.ArgumentParser(prog="devguard.attack")
    parser.add_argument("--root", default=".")
    parser.add_argument("--job", required=True, help="JSON file with targets, files, app and login")
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)
    logging.disable()  # attacks make the app log one error after another
    out, job = Path(args.out).resolve(), json.loads(Path(args.job).read_text(encoding="utf-8"))
    results = attack(args.root, job.get("targets", ()), job.get("files", ()), job.get("app"), job.get("login"),
                     job.get("share", (0, 1)))
    out.write_text(json.dumps(results), encoding="utf-8")
    os._exit(0)  # The app may have left threads running.


if __name__ == "__main__":
    main()
