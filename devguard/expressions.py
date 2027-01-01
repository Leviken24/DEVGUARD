"""Which outside text can end up in the value of a GitHub Actions expression."""
import re

PULL = {"pull_request", "pull_request_target", "pull_request_review", "pull_request_review_comment"}
COMMENT = {"issue_comment", "pull_request_review_comment", "commit_comment", "discussion_comment"}
# What a stranger can write, and the events that carry it.
SOURCES = {
    "github.head_ref": {"pull_request", "pull_request_target"},
    "github.event.pull_request.title": PULL,
    "github.event.pull_request.body": PULL,
    "github.event.pull_request.head.ref": PULL,
    "github.event.pull_request.head.label": PULL,
    "github.event.pull_request.head.repo.default_branch": PULL,
    "github.event.pull_request.head.repo.description": PULL,
    "github.event.pull_request.head.repo.homepage": PULL,
    "github.event.issue.title": {"issues", "issue_comment"},
    "github.event.issue.body": {"issues", "issue_comment"},
    "github.event.comment.body": COMMENT,
    "github.event.review.body": {"pull_request_review"},
    "github.event.discussion.title": {"discussion", "discussion_comment"},
    "github.event.discussion.body": {"discussion", "discussion_comment"},
    "github.event.pages.*.page_name": {"gollum"},
    "github.event.pages.*.title": {"gollum"},
    "github.event.merge_group.head_ref": {"merge_group"},
    "github.event.merge_group.head_commit.message": {"merge_group"},
    "github.event.changes.title.from": PULL | {"issues"},
    "github.event.changes.body.from": PULL | COMMENT | {"issues"},
    "github.event.changes.head.ref.from": PULL,
    "github.event.head_commit.message": {"push"},
    "github.event.head_commit.author.email": {"push"},
    "github.event.head_commit.author.name": {"push"},
    "github.event.head_commit.committer.email": {"push"},
    "github.event.head_commit.committer.name": {"push"},
    "github.event.commits.*.message": {"push"},
    "github.event.commits.*.author.email": {"push"},
    "github.event.commits.*.author.name": {"push"},
    "github.event.commits.*.committer.email": {"push"},
    "github.event.commits.*.committer.name": {"push"},
    "github.event.workflow_run.head_branch": {"workflow_run"},
    "github.event.workflow_run.display_title": {"workflow_run"},
    "github.event.workflow_run.head_commit.message": {"workflow_run"},
    "github.event.workflow_run.head_commit.author.email": {"workflow_run"},
    "github.event.workflow_run.head_commit.author.name": {"workflow_run"},
    "github.event.workflow_run.head_commit.committer.email": {"workflow_run"},
    "github.event.workflow_run.head_commit.committer.name": {"workflow_run"},
    "github.event.workflow_run.head_repository.description": {"workflow_run"},
    "github.event.workflow_run.pull_requests.*.head.ref": {"workflow_run"},
}
CALLED = {"workflow_call", "composite"}  # the event then belongs to whoever calls this file
EXPRESSION = re.compile(r"\$\{\{((?:'(?:[^']|'')*'|[^'])*?)\}\}", re.S)
TOKEN = re.compile(r"\s*(?:(?P<text>'(?:[^']|'')*')|(?P<op>&&|\|\||==|!=|<=|>=|[<>!(),\[\]])"
                   r"|(?P<name>\.?[A-Za-z_*][\w*-]*(?:\.[\w*-]+)*)|(?P<number>[-+]?[\d.]+\w*))")
TRUE_OR_FALSE = {"contains", "startswith", "endswith", "hashfiles", "success", "failure", "always", "cancelled"}


class _Parser:
    """Follows GitHub's rules for which operand becomes the value: `a && b` is b, or an empty a."""

    def __init__(self, text):
        self.tokens, position = [], 0
        text = text.strip()
        while position < len(text):
            match = TOKEN.match(text, position)
            if not match:
                raise ValueError("not a valid expression")
            self.tokens.append((match.lastgroup, match[match.lastgroup]))
            position = match.end()
        self.i = 0

    def next_is(self, *wanted):
        return self.i < len(self.tokens) and self.tokens[self.i][0] == "op" and self.tokens[self.i][1] in wanted

    def take(self):
        if self.i >= len(self.tokens):
            raise ValueError("expression ends early")
        self.i += 1
        return self.tokens[self.i - 1]

    def either(self):
        found = self.both()
        while self.next_is("||"):
            self.take()
            found = found | self.both()
        return found

    def both(self):
        found = self.compared()
        while self.next_is("&&"):
            self.take()
            found = self.compared()
        return found

    def compared(self):
        found = self.single()
        while self.next_is("==", "!=", "<", ">", "<=", ">="):
            self.take()
            self.single()
            found = frozenset()
        return found

    def single(self):
        kind, value = self.take()
        if kind in ("text", "number"):
            return frozenset()
        if value == "!":
            self.single()
            return frozenset()
        if value == "(":
            found = self.either()
            self.take()
            return found
        if kind != "name":
            raise ValueError("unexpected " + value)
        if self.next_is("("):
            self.take()
            found = frozenset()
            while not self.next_is(")"):
                found |= self.either()
                if self.next_is(","):
                    self.take()
            self.take()
            while self.i < len(self.tokens) and (self.next_is("[") or self.tokens[self.i][1].startswith(".")):
                if self.take()[1] == "[":
                    self.either()
                    self.take()
            name = value.lower()
            if name in TRUE_OR_FALSE:
                return frozenset()
            if name == "tojson":
                return frozenset((path, True) for path, _ in found)
            return found
        path = value
        while self.i < len(self.tokens):
            if self.next_is("["):
                self.take()
                kind, part = self.take()
                if kind == "text" and self.next_is("]"):
                    path += "." + part[1:-1]
                else:
                    self.i -= 1
                    self.either()
                    path += ".*"
                self.take()
            elif self.tokens[self.i][0] == "name" and self.tokens[self.i][1].startswith("."):
                path += self.take()[1]
            else:
                break
        return frozenset([(path.lower(), False)])


def references(expression):
    """(path, whether it was turned into JSON) of everything that can become part of the value."""
    try:
        parser = _Parser(expression)
        found = parser.either()
        return found if parser.i == len(parser.tokens) else frozenset()
    except (ValueError, RecursionError):
        return frozenset()


def _matches(path, source, as_json):
    path, source = path.split("."), source.split(".")
    if len(path) > len(source) or (len(path) < len(source) and not as_json):
        return False
    return all(a == b or "*" in (a, b) for a, b in zip(path, source))


def source_of(path, as_json, events):
    """The outside text this path holds under these events, as (name, events that carry it), or None."""
    for source, carriers in SOURCES.items():
        if _matches(path, source, as_json):
            carriers = (carriers & events) | (CALLED & events)
            if carriers:
                return source, carriers
    return None
