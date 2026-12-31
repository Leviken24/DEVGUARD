"""Can one user open, change or delete what belongs to another user?

Two made-up accounts are used. The first saves items that hold a secret word, and the second tries to
get at them. Much data is meant to be shared, so being able to see something is not enough:

- Reading counts only if the app itself treats the item as private: one of its pages lists it for the
  owner, and no such page shows it to the other user or to a visitor.
- Changing or deleting counts only if the item is saved with an owner, and really changed or vanished.
"""
import re

from .prepare import EMAIL, NAME, NOT_SEEDED, cookies, set_cookies

CATEGORY = "broken-access-control"
OWNER = re.compile(r"(.*_)?(user|owner|author|creator|account|member|customer|sender|recipient|receiver|username|email)(_?id)?|"
                   r"created_by|posted_by|added_by", re.I)
ID = re.compile(r"(.*_)?(id|pk|key|uuid|slug|token|number|no)|.*[a-z]Id", re.I)
MAX_ITEMS = 8


DATE = re.compile(r"\d{4}-\d\d-\d\d([T ]\d\d:\d\d(:\d\d(\.\d+)?)?)?(Z|[+-]\d\d:?\d\d)?")


def expressions(value, session, g):
    """Python code that gives this value while the owner is signed in, such as g.user["id"]."""
    ways = []
    for name, thing in g.items():
        if name == "_login_user":
            ways += [f"current_user.{key} (from flask_login)" for key in ("id", "username", "email", "name")
                     if getattr(thing, key, None) == value]
        elif name.startswith("_"):
            continue
        elif type(thing) is type(value) and thing == value:
            ways.append(f"g.{name}")
        elif hasattr(thing, "keys"):
            ways += [f'g.{name}["{key}"]' for key in thing.keys() if OWNER.fullmatch(key) or key in ("id", "name")
                     if thing[key] == value]
        else:
            ways += [f"g.{name}.{key}" for key in ("id", "username", "email", "name") if getattr(thing, key, None) == value]
    return ways + [f'session["{key}"]' for key, thing in session.items()
                   if not key.startswith("_") and type(thing) is type(value) and thing == value]


class Access:
    """`send_as(client)` gives an Attacker, `rows()` lists every saved row, `keep()` saves the current data."""

    def __init__(self, app, owner, other, send_as, rows, keep):
        self.app, self.rows, self.send_as = app, rows, send_as
        self.people = {"owner": (owner, cookies(owner)), "other": (other, cookies(other)), "visitor": (None, None)}
        self.save_items()
        mine = [row for *_, row in rows() if NAME in row.values() or EMAIL in row.values()]
        self.names = {NAME, EMAIL} | {row["id"] for row in mine if row.get("id") is not None}
        self.items = [i for i in self.find_items() if i][:MAX_ITEMS]
        self.snapshot = keep()
        self.private = self.find_private() if self.items else set()

    def sender(self, person, function=None):
        client, saved = self.people[person]
        if client:
            set_cookies(client, saved)
        return self.send_as(client, function)

    def save_items(self):
        """Fill in every form that saves something, each with its own secret word."""
        for number, rule in enumerate(self.app.url_map.iter_rules()):
            if "POST" not in rule.methods or NOT_SEEDED.search(f"{rule.endpoint} {rule.rule}"):
                continue
            word, sender = f"dgsecret{number}x", self.sender("owner")
            known = sender.discover(rule, "POST", {})[0]
            slots = [k for k, v in known.items() if k[0] in ("form", "json") and k[1] and v == "1"
                     and not ID.fullmatch(k[1])]
            for chosen in [slots, *([s] for s in slots[:6] if len(slots) > 1)]:
                sender.send("POST", sender.url(rule, {}), {**known, **{s: word for s in chosen}})
                if any(word in map(str, row.values()) for *_, row in self.rows()):
                    break

    def find_items(self):
        for path, table, number, row in self.rows():
            words = {w for v in row.values() if isinstance(v, str) for w in re.findall(r"dgsecret\d+x", v)}
            if words:
                owned = any(OWNER.fullmatch(name) and value in self.names for name, value in row.items())
                yield {"where": (path, table, number), "row": row, "words": words, "owned": owned}

    def find_private(self):
        seen = {person: "" for person in self.people}
        for rule in self.app.url_map.iter_rules():
            if "GET" in rule.methods and not rule.arguments and not re.search("log_?-?out|sign_?-?out", rule.rule):
                for person in seen:
                    response = self.sender(person).send("GET", rule.rule, {})[1]
                    seen[person] += response.get_data(as_text=True) if response is not None else ""
        words = {word for item in self.items for word in item["words"]}
        return {w for w in words if w in seen["owner"] and w not in seen["other"] + seen["visitor"]}

    def facts(self, item, visit):
        """What a fix needs to know: the owner column, and how this app's code names the signed-in user."""
        if not item["owned"]:
            return ""
        owners = {name: value for name, value in item["row"].items() if OWNER.fullmatch(name) and value in self.names}
        text = [f'The table "{item["where"][1]}" has the columns {", ".join(item["row"])}.']
        if len(owners) > 1:
            text.append(f"Each of its columns {' and '.join(owners)} names someone who may use the row. Allow all of them.")
        from flask import g, session
        found = {}

        def look(response):  # by now the app's own code has filled in g
            for column, value in owners.items():
                found.setdefault(column, []).extend(expressions(value, dict(session), vars(g)))
            return response

        self.app.after_request_funcs.setdefault(None, []).append(look)
        try:
            visit()
        finally:
            self.app.after_request_funcs[None].remove(look)
        for column in owners:
            ways = list(dict.fromkeys(found.get(column, [])))[:3]
            text.append(f'The column "{column}" says who owns the row.' + (
                f" For the signed-in user it equals {' or '.join(ways)}. Nothing else holds this value." if ways else ""))
        return " ".join(text)

    def saved(self, item):
        return next((row for *where, row in self.rows() if tuple(where) == item["where"]), None)

    def address(self, names, row):
        """Which part of the address or form points at this row?"""
        return {name: row[name] if row.get(name) is not None else row.get("id") for name in names
                if row.get(name) is not None or (ID.fullmatch(name) and row.get("id") is not None)}

    def check(self, function, restore, describe):
        """The same kind of result as Attacker.run()."""
        tried, normal, reached = 0, [], False
        for rule, method in self.sender("owner", function).routes(direct_only=True):
            for number, item in enumerate(self.items):
                def attempt(person, inputs):
                    restore(self.snapshot)
                    sender = self.sender(person, function)
                    sender.ids = self.address(rule.arguments, item["row"])
                    url = sender.url(rule, {})
                    ran, response = sender.send(method, url, inputs) if url else (False, None)
                    page = response.get_data(as_text=True) if response is not None else ""
                    return ran, response.status_code if response is not None else 500, page, url

                restore(self.snapshot)
                sender = self.sender("owner", function)
                sender.ids = self.address(rule.arguments, item["row"])
                known = {k: v for k, v in sender.discover(rule, method, {})[0].items() if not k[0].endswith("-name")}
                pointers = {k: str(v) for k in known for v in self.address([k[1]], item["row"]).values()
                            if k[0] in ("args", "form", "json") and ID.fullmatch(k[1])}
                if not sender.ids and not pointers:
                    continue
                inputs = {**known, **pointers}
                ran, status, page, _ = attempt("owner", inputs)
                if not ran or status >= 400:
                    continue
                reached = True
                after = self.saved(item)
                shown = bool(item["words"] & self.private and any(w in page for w in item["words"] & self.private))
                changes = item["owned"] and not self.intact(item, after)
                again = attempt("owner", inputs)
                same = again[1:3] == (status, page) and self.saved(item) == after
                # Not only the page: a fix must also leave the owner able to change and delete.
                normal.append([f"{method} {rule.rule} as the owner of item {number}",
                               [status, DATE.sub("DATE", f"{page}\nsaved: {after}"), []] if same else None])
                if not shown and not changes:
                    continue
                for person in ("other", "visitor"):
                    ran, _, page, url = attempt(person, inputs)
                    tried += ran
                    left, who = self.saved(item), "a second user" if person == "other" else "a visitor without an account"
                    proof = None
                    if ran and shown and any(w in page for w in item["words"] & self.private):
                        proof = f"{who} could read something private that the first user saved"
                    elif ran and changes and not self.intact(item, left):
                        proof = f"{who} could {'change' if left else 'delete'} something that the first user saved"
                    if proof:
                        return {"outcome": "worked", "tried": tried, "proof": proof, "normal": normal,
                                "hint": self.facts(item, lambda: attempt("owner", inputs)),
                                "request": describe(method, url, inputs), "signed_in": person == "other"}
        if not tried:
            raise LookupError("no saved item of another user could be tried here" if reached or self.items
                              else "no form saved anything that belongs to a user")
        return {"outcome": "blocked", "tried": tried, "normal": normal}

    def intact(self, item, row):
        return row is not None and all(any(w in str(v) for v in row.values()) for w in item["words"])
