"""Pipeline Guard: find and fix holes in GitHub Actions workflows.

GitHub pastes ${{ ... }} into a script before the shell starts, so a pull request title or a branch
name can become a command. This follows such text from where a stranger writes it to the script that
runs it, moves it into an environment variable, and replays the script, harmlessly, before and after.

It needs no AI, and it never carries out a step: see dry_run in shell.py.
"""
import copy
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .expressions import CALLED, EXPRESSION, references, source_of
from .replay import PROOF, payloads, powershell_edits, python_edits, replay
from .shell import MARK, bash_places, bash_variable, dry_output, is_reparsed, javascript_edits
from .source import diff

OPEN = {"pull_request_target", "issues", "issue_comment", "discussion", "discussion_comment",
        "workflow_run", "commit_comment", "gollum"}
# Actions whose outputs hold text written by others: (output names, events that carry it, what it is).
PULLS, ISSUES = {"pull_request", "pull_request_target"}, {"issues", "issue_comment"}
CHANGED_FILES = "names of the changed files"
ACTION_OUTPUTS = [
    (r"tj-actions/changed-files", r".*files", PULLS | {"push"}, CHANGED_FILES),
    (r"dorny/paths-filter", r".*_files", PULLS | {"push"}, CHANGED_FILES),
    (r"tj-actions/branch-names", r".*branch.*", PULLS, "the pull request's branch name"),
    (r"xt0rted/pull-request-comment-branch|eficode/resolve-pr-refs", r"head_ref", ISSUES | PULLS, "the pull request's branch name"),
    (r"peter-evans/find-comment", r"comment-body", ISSUES | PULLS, "a comment"),
    (r"[\w.-]+/[\w.-]*issue[\w.-]*pars[\w.-]*", r".*", ISSUES, "the issue's text"),
    (r"xt0rted/slash-command-action", r"command-arguments", ISSUES, "a comment"),
    (r"octokit/request-action", r"data", None, "an answer from GitHub that includes text written by others"),
]
# Actions that hand their input on, in another form.
JAVASCRIPT_REPARSED = re.compile(r"(?<!exec\.)\b(?:eval|Function|exec|execSync)\s*\(")
POWERSHELL_REPARSED = re.compile(r"\b(?:iex|Invoke-Expression|cmd(?:\.exe)?\s+/c|bash\s+-c|pwsh\s+-c\w*|powershell\s+-c\w*)\b|\[scriptblock\]::Create", re.I)
SEVERAL_LINES = re.compile(r"title|body|message|comment|file|gh reads|answer|description|issue's text")
TO_ENV = re.compile(r"(?:>>?|\|\s*tee\s+(?:-a|--append))\s*[\"']?\$\{?GITHUB_ENV\}?[\"']?")
FINDS_HEAD = re.compile(r"\bpulls\.get\b|headRef|\.head\.(?:ref|sha)\b|pull-request-comment-branch|resolve-pr-refs|github/branch-deploy")
PASSES_ON = re.compile(r"/[\w.-]*(?:replace|string|pars|regex|split|json|yaml)[\w.-]*$", re.I)
GETS_TEXT = re.compile(r"\bgh\s+(?:pr|issue)\s+(?:view|list)\b.*(?:\btitle\b|\bbody\b|headRefName|\bcomments\b|\bfiles\b)"
                       r"|\bgh\s+api\b.*(?:pulls|issues|comments).*(?:\.title|\.body|head\.ref|\.filename)")
LISTS_FILES = re.compile(r"\bgit\s+(?:diff|diff-tree|log|show)\b.*--name-(?:only|status)")
READS_FILE = re.compile(r"\$\(\s*(?:<|(?:cat|jq|head|tail|sed|awk|grep|yq)\b)")
NUMBER_ONLY = re.compile(r"\^\[0-9\]\+\$|\^\\d\+\$")
# Inputs of popular actions that run as a script, with its language.
SCRIPT_INPUTS = {
    "amadevus/pwsh-script": ("script", "powershell"), "azure/powershell": ("inlineScript", "powershell"),
    "azure/cli": ("inlineScript", "bash"), "appleboy/ssh-action": ("script", "bash"), "addnab/docker-run-action": ("run", "bash"),
    "nick-fields/retry": ("command", "bash"), "nick-invision/retry": ("command", "bash"), "mikefarah/yq": ("cmd", "bash"),
}
CLEANED = re.compile(r"\btr\s+-\w*(?:cd|dc)|sha\d*sum|md5sum|\bwc\b|grep\s+-\w*[cq]|\bbase64\b(?!.*(?:-d|--decode))")
RUNS_CODE = re.compile(r"\b(npm|npx|yarn|pnpm|bun|node|pip|python3?|pytest|tox|nox|uv|poetry|make|cmake|cargo|go|mvn|gradle|"
                       r"bundle|rake|composer|docker|bash|sh|pre-commit|dotnet)\b|(?:^|[;&|(])\s*\.{0,2}/[\w.]|gradlew|mvnw", re.M)
THEIR_CODE = re.compile(r"github\.event\.pull_request\.head\.|github\.head_ref|github\.event\.workflow_run\.head_|refs/pull/", re.I)
FETCHES_THEIRS = re.compile(r"\bgh\s+pr\s+checkout\b|\bgit\s+(?:fetch|pull|checkout|clone|switch)\b[^\n]*(?:pull/|github\.event\.pull_request\.head|"
                            r"github\.head_ref|github\.event\.workflow_run\.head_)", re.I)
PATCHED = {2: 8, 3: 7, 4: 4, 5: 1, 6: 1}  # first minor version of actions/checkout that refuses a fork's code
NO_FIX = "There is no safe automatic rewrite here: {}. Hand the text over in an environment variable and use it only as data."
LANGUAGES = {"bash": "Bash", "javascript": "JavaScript", "powershell": "PowerShell", "python": "Python"}


@dataclass(frozen=True)
class Taint:
    source: str
    events: frozenset
    trace: tuple

    def then(self, step):
        return Taint(self.source, self.events, self.trace + (step,))


@dataclass
class Scope:
    events: set
    env: dict = field(default_factory=dict)      # name -> Taint or None
    outputs: dict = field(default_factory=dict)  # "step.name" -> Taint
    needs: dict = field(default_factory=dict)    # "job.name" -> Taint
    inputs: dict = field(default_factory=dict)   # name -> Taint
    raw: dict = field(default_factory=dict)      # environment name -> what the file says
    matrix: dict = field(default_factory=dict)   # name -> Taint
    fixed_branch: bool = False                   # workflow_run only reacts to branches with these exact names
    heads: set = field(default_factory=set)      # steps that look up the pull request's branch or commit
    artifact: bool = False                       # a stranger's files are on this machine

    def taint(self, expression):
        for path, as_json in sorted(references(expression)):
            known = source_of(path, as_json, self.events)
            if known and self.fixed_branch and known[0].endswith("workflow_run.head_branch"):
                continue
            if known:
                return Taint(known[0], frozenset(known[1]), (known[0],))
            parts = path.split(".")
            if parts[0] == "env" and len(parts) == 2:
                hit = next((t for name, t in self.env.items() if name.lower() == parts[1] and t), None)
            elif parts[0] == "steps" and len(parts) == 4:
                hit = self.outputs.get(f"{parts[1]}.{parts[3]}") or self.outputs.get(f"{parts[1]}.*")
            elif parts[0] == "needs" and len(parts) == 4:
                hit = self.needs.get(f"{parts[1]}.{parts[3]}")
            elif parts[0] == "inputs" and len(parts) == 2:
                hit = self.inputs.get(parts[1])
            elif parts[0] == "matrix" and len(parts) > 1:
                hit = self.matrix.get(parts[1]) or self.matrix.get("*")
            elif path.startswith("github.event.inputs."):
                hit = self.inputs.get(parts[-1])
            else:
                hit = None
            if hit:
                return hit
        return None

    def text(self, value):
        """The first taint in a text that may hold several expressions."""
        return next(filter(None, (self.taint(m[1]) for m in EXPRESSION.finditer(str(value)))), None)


def workflow_files(root, wanted=None):
    """Workflow and action files inside root. Links are ignored."""
    root = Path(root).resolve()
    found = [*root.glob(".github/workflows/*.y*ml"), *root.rglob("action.y*ml")]
    names = {p.relative_to(root).as_posix() for p in found if p.suffix in (".yml", ".yaml") and p.is_file()
             and not p.is_symlink() and p.resolve().is_relative_to(root)
             and not {".git", "node_modules", ".venv", "venv"} & set(p.relative_to(root).parts)}
    return sorted(names if wanted is None else names & {Path(w).as_posix() for w in wanted})


def _mapping(value):
    return value if isinstance(value, dict) else {}


def _steps(steps):
    return [(i, s) for i, s in enumerate(steps if isinstance(steps, list) else []) if isinstance(s, dict)]


def _load(path):
    """The file as plain text values, or None when it is not a workflow this can read."""
    try:
        text = path.read_bytes().decode("utf-8")
        data = yaml.load(text, yaml.BaseLoader)
    except (yaml.YAMLError, OSError, UnicodeDecodeError, RecursionError):
        return None
    return (text, data) if isinstance(data, dict) and _size(data, {}) < 1_000_000 else None


def _size(value, known):
    """How much text the file stands for. A few lines of YAML aliases can stand for terabytes."""
    if isinstance(value, str):
        return len(value) + 1
    if id(value) not in known:
        known[id(value)] = 10 ** 9  # an alias inside itself
        parts = [*value.keys(), *value.values()] if isinstance(value, dict) else value
        known[id(value)] = 1 + sum(_size(part, known) for part in parts)
    return known[id(value)]


def _output_is_safe(step, text):
    """Whether this version and these settings of a known action already return harmless text."""
    action, _, version = str(step.get("uses", "")).partition("@")
    settings = _mapping(step.get("with"))
    if action.lower() == "dorny/paths-filter":
        return settings.get("list-files") in ("shell", "escape")
    if action.lower() == "xt0rted/slash-command-action":  # by default, only people with write access
        return settings.get("permission-level", "write") in ("write", "admin")
    if action.lower() != "tj-actions/changed-files":
        return False
    comment = re.search(re.escape(version) + r"\s*#\s*v?(\d+)", text)
    major = re.match(r"v(\d+)", version) or comment
    return bool(major) and int(major[1]) >= 41 and settings.get("safe_output") != "false"


def _events(data):
    if "runs" in data:
        return {"composite"}
    on = data.get("on")
    return {str(e) for e in on} if isinstance(on, (dict, list)) else {str(on)}


def _fixed_branch(data):
    run = _mapping(_mapping(data.get("on")).get("workflow_run"))
    names = run.get("branches")
    names = [names] if isinstance(names, str) else names
    return bool(names) and not any(re.search(r"[*?\[+!]", str(n)) for n in names)


def _guarded(events, *conditions):
    """Conditions that let only people with write access through. Anything with || may have a way around."""
    for text in conditions:
        text = re.sub(r"\s+", " ", str(text or ""))
        if "||" in text or "!(" in text.replace(" ", ""):
            continue
        # Only people with triage access or more can add a label.
        if re.search(r"(?<!!)contains\(\s?github\.event\.(?:pull_request|issue)\.labels\.\*\.name, '[^']+'\s?\)", text):
            return True
        match = re.search(r"(?<!!)contains\(\s?fromJSON\('\[([^\]]*)\]'\), github\.event\.(\w+)\.author_association\s?\)", text, re.I)
        if match and not set(re.findall(r"\w+", match[1])) - {"OWNER", "MEMBER", "COLLABORATOR"} \
                and source_of(f"github.event.{match[2]}.body", False, set(events)):
            return True
        if re.search(r"head\.repo\.full_name == github\.repository\b|github\.repository == github\.event\.pull_request\.head\.repo\.full_name"
                     r"|head\.repo\.fork == false|!\s?github\.event\.pull_request\.head\.repo\.fork\b"
                     , text):
            return True
        if re.search(r"github\.(?:actor|triggering_actor|event\.(?:comment|sender)\.(?:user\.)?login) == '[\w-]+'", text):
            return True  # one named person; a bot's name ends in [bot], and bots act on others' behalf
        if "workflow_run" in events and re.search(r"github\.event\.workflow_run\.(?:event == '(?:push|schedule|workflow_dispatch|release)'"
                                                  r"|head_repository\.full_name == github\.repository\b)", text):
            return True
        match = re.search(r"github\.event\.(\w+)\.author_association == '(?:OWNER|MEMBER|COLLABORATOR)'", text)
        if match and source_of(f"github.event.{match[1]}.body", False, set(events)):
            return True
    return False


def _language(step, job, data):
    """bash, javascript, or the name of another shell."""
    if str(step.get("uses", "")).lower().startswith("actions/github-script@"):
        return "javascript"
    known = SCRIPT_INPUTS.get(str(step.get("uses", "")).split("@")[0].lower())
    if known:
        return known[1]
    shell = step.get("shell") or _mapping(_mapping(job.get("defaults")).get("run")).get("shell") \
        or _mapping(_mapping(data.get("defaults")).get("run")).get("shell")
    if not shell:
        shell = "pwsh" if "windows" in str(job.get("runs-on", "")).lower() else "bash"
    name = Path(str(shell).split()[0]).name.lower()
    return {"sh": "bash", "pwsh": "powershell", "python3": "python"}.get(name, name)


def _script(step):
    if isinstance(step.get("run"), str):
        return "run", step["run"]
    if str(step.get("uses", "")).lower().startswith("actions/github-script@"):
        script = _mapping(step.get("with")).get("script")
        return ("script", script) if isinstance(script, str) else None
    known = SCRIPT_INPUTS.get(str(step.get("uses", "")).split("@")[0].lower())
    script = known and _mapping(step.get("with")).get(known[0])
    return (known[0], script) if isinstance(script, str) else None


def _flows(script, scope, language):
    """What a script passes on: {output name: Taint}, {environment name: Taint}, [(line, environment name, Taint)]."""
    variables = {name: t for name, t in scope.env.items() if t}
    outputs, env, writes, block = {}, {}, [], None

    def of(line):
        if CLEANED.search(line):
            return None
        hit = scope.text(line)
        if hit:
            return hit
        if language == "javascript":
            for match in re.finditer(r"context\.payload\.([\w.?]+)|process\.env\.(\w+)|\b(\w+)\b", line):
                if match[1]:
                    known = source_of("github.event." + match[1].replace("?", "").lower(), False, scope.events)
                    if known:
                        return Taint(known[0], frozenset(known[1]), (known[0],))
                elif variables.get(match[2] or match[3]) and (match[2] or match[3] in locals_):
                    return variables[match[2] or match[3]]
            return None
        if "GITHUB_EVENT_PATH" in line:
            for match in re.finditer(r"(?<![\w/])\.([a-z_]+(?:\.[a-z_]+)+)", line):
                known = source_of("github.event." + match[1], False, scope.events)
                if known:
                    return Taint(known[0], frozenset(known[1]), (known[0],))
        if LISTS_FILES.search(line):
            return Taint(CHANGED_FILES, frozenset(scope.events), (CHANGED_FILES,))
        if GETS_TEXT.search(line):
            return Taint("text that gh reads from GitHub", frozenset(scope.events), ("text that gh reads from GitHub",))
        if scope.artifact and (READS_FILE.search(line) or re.match(r"\s*cat\s+[^<|]", line)
                               or re.search(r"\bgit\s+(?:log|show)\b.*%(?:s|B|b)", line)) and not NUMBER_ONLY.search(script):
            return Taint("a file from a pull request", frozenset(scope.events), ("a file from a pull request",))
        for match in re.finditer(r"\$\{?(\w+)", line):
            if variables.get(match[1]):
                return variables[match[1]]
        return None

    locals_ = set()
    for number, line in enumerate(script.split("\n")):
        hit = of(line)
        if language == "javascript":
            if match := re.search(r"setOutput\(\s*['\"]([\w-]+)['\"]", line):
                if hit:
                    outputs[match[1].lower()] = hit
            elif match := re.match(r"\s*(?:const|let|var)\s+(\w+)\s*=", line):
                locals_.add(match[1])
                variables[match[1]] = hit
            elif re.match(r"\s*return\b", line) and hit:
                outputs["result"] = hit
            continue
        if match := re.match(r"\s*(?:export\s+|local\s+|readonly\s+)?(\w+)=", line):
            # A later plain value may come from one branch of an if, so only cleaning removes the taint.
            variables[match[1]] = hit or (None if CLEANED.search(line) else variables.get(match[1]))
        if match := re.search(r"([\w-]+)<<", line):
            block = match[1]
        elif hit and (match := re.search(r"::set-output name=([\w-]+)::", line)):
            outputs[match[1].lower()] = hit
        elif hit and re.match(r"\s*cat\s", line) and re.search(r"GITHUB_(?:ENV|PATH)", script) and (block or "GITHUB_" in line):
            writes.append((number, block or "*", hit))
        elif hit and re.search(r"\b(?:echo|printf|print)\b", line):
            match = re.search(r"(?:echo|printf|print)\s+(?:-\w+\s+)*[\"']?([\w-]+)=", line)
            name = match[1] if match else block
            if name and "GITHUB_ENV" in script and "GITHUB_OUTPUT" not in line:
                env[name] = hit
                writes.append((number, name, hit))
            if "GITHUB_PATH" in line:
                writes.append((number, "PATH", hit))
            if name and "GITHUB_OUTPUT" in script and "GITHUB_ENV" not in line:
                outputs[name.lower()] = hit
    return outputs, env, writes


def _local_call(path, uses):
    """The file in this repository that `uses: ./...` refers to, as possible names."""
    if not str(uses).startswith(("./", ".github/")):
        return []
    target = Path(str(uses).split("@")[0]).as_posix()
    return [target] if target.endswith((".yml", ".yaml")) else [f"{target}/action.yml", f"{target}/action.yaml"]


def _walk(path, text, data, inputs, needs, returns):
    """Visit every step with what is known at that point. Yields (job name, job, index, step, scope)."""
    events = _events(data)
    composite = "composite" in events
    if composite and _mapping(data["runs"]).get("using") != "composite":
        return
    jobs = {"": {"steps": _mapping(data.get("runs")).get("steps")}} if composite else _mapping(data.get("jobs"))
    for job_name, job in jobs.items():
        job, job_id = _mapping(job), str(job_name).lower()
        scope = Scope(events, fixed_branch=_fixed_branch(data), needs=needs, inputs=inputs.get(path, {}))
        _add_env(scope, data.get("env"), "workflow env")
        _add_env(scope, job.get("env"), "job env")
        if job.get("uses"):
            _pass_inputs(path, job, scope, inputs)
            for name, taint in _returned(job, returns).items():
                needs[f"{job_id}.{name}"] = taint.then(f"needs.{job_name}.outputs.{name}")
        matrix = _mapping(job.get("strategy")).get("matrix")
        for name, value in matrix.items() if isinstance(matrix, dict) else [("*", matrix)]:
            taint = scope.text(value)
            if taint:
                scope.matrix["*" if name == "include" else name.lower()] = taint.then(f"matrix {name}")
        for index, step in _steps(job.get("steps")):
            inside = copy.copy(scope)
            inside.env, inside.raw = dict(scope.env), dict(scope.raw)
            _add_env(inside, step.get("env"), "env")
            yield job_name, job, index, step, inside
            _pass_inputs(path, step, inside, inputs)
            step_id = str(step.get("id", "")).lower()
            script = _script(step)
            if script:
                outputs, env, _ = _flows(script[1], inside, _language(step, job, data))
                for name, taint in outputs.items():
                    if step_id:
                        scope.outputs[f"{step_id}.{name}"] = taint.then(f"steps.{step_id}.outputs.{name}")
                for name, taint in env.items():
                    scope.env[name] = taint.then(f"GITHUB_ENV {name}")
            uses = str(step.get("uses", "")).split("@")[0]
            if step_id and FINDS_HEAD.search(uses if not script else script[1]):
                scope.heads.add(step_id)
            if step_id and uses:
                for name, taint in _returned(step, returns).items():
                    scope.outputs[f"{step_id}.{name}"] = taint.then(f"steps.{step_id}.outputs.{name}")
                passed = next(filter(None, map(inside.text, _mapping(step.get("with")).values())), None)
                for action, names, carriers, label in ACTION_OUTPUTS:
                    if _output_is_safe(step, text):
                        continue
                    if re.fullmatch(action, uses, re.I) and (carriers is None or carriers & events or composite):
                        taint = Taint(label, frozenset((carriers or events) & events or events), (label,))
                        for name in _used_outputs(text, step_id):
                            if re.fullmatch(names, name, re.I):
                                scope.outputs[f"{step_id}.{name}"] = taint.then(f"steps.{step_id}.outputs.{name}")
                if passed and PASSES_ON.search(uses):
                    for name in _used_outputs(text, step_id):
                        scope.outputs[f"{step_id}.{name}"] = passed.then(f"steps.{step_id}.outputs.{name}")
            if _takes_their_code(step, inside, text, (job_name, index)) and "issue_comment" not in events:
                scope.artifact = True
            # Files from a stranger's build are on this machine from here on.
            if "dawidd6/action-download-artifact" in uses and events & OPEN:
                scope.artifact = True
            if "workflow_run" in events and (re.search(r"download-artifact", uses) or re.search(r"gh run download|artifacts_url", str(step.get("run", "")))
                                             or "downloadArtifact" in str(step.get("with", ""))):
                scope.artifact = True
        for name, value in _mapping(job.get("outputs")).items():
            taint = scope.text(value)
            if taint:
                needs[f"{job_id}.{name.lower()}"] = taint.then(f"needs.{job_name}.outputs.{name}")
        if composite:
            _add_returns(path, scope, data.get("outputs"), returns)
    called = _mapping(_mapping(data.get("on")).get("workflow_call")) if isinstance(data.get("on"), dict) else {}
    end = Scope(events, needs={}, outputs={f"{k}": v for k, v in needs.items()}, inputs=inputs.get(path, {}))
    for name, value in _mapping(called.get("outputs")).items():
        value = re.sub(r"\bjobs\.", "steps.", str(_mapping(value).get("value", "")))
        _add_returns(path, end, {name: {"value": value}}, returns)


def _add_returns(path, scope, outputs, returns):
    for name, value in _mapping(outputs).items():
        taint = scope.text(_mapping(value).get("value", ""))
        if taint:
            returns.setdefault(path, {})[name.lower()] = taint


def _returned(caller, returns):
    """Outside text that a workflow or action in this repository hands back to its caller."""
    found = {}
    for target in _local_call("", caller.get("uses")):
        found.update(returns.get(target, {}))
    return found


def _used_outputs(text, step_id):
    return {m.lower() for m in re.findall(rf"steps\.{re.escape(step_id)}\.outputs\.([\w-]+)", text, re.I)}


def _add_env(scope, env, where):
    for name, value in _mapping(env).items():
        taint = scope.text(value)
        scope.env[name] = taint.then(f"{where} {name}") if taint else None
        scope.raw[name] = str(value)


def _pass_inputs(path, caller, scope, inputs):
    for target in _local_call(path, caller.get("uses")):
        for name, value in _mapping(caller.get("with")).items():
            taint = scope.text(value)
            if taint:
                inputs.setdefault(target, {}).setdefault(name.lower(), taint.then(f"{path} passes it as input {name}"))


def pipeline(root, wanted=None):
    """Findings in the wanted workflow files. All files are read, because text can flow between them."""
    root = Path(root).resolve()
    files = {name: loaded for name in workflow_files(root) if (loaded := _load(root / name))}
    chosen = set(workflow_files(root, wanted))
    inputs, returns, needs = {}, {}, {name: {} for name in files}
    for _ in range(3):  # jobs and files may be listed in any order
        for name, (text, data) in files.items():
            for _ in _walk(name, text, data, inputs, needs[name], returns):
                pass
    items = []
    for name, (text, data) in files.items():
        checked_out = None
        for job_name, job, index, step, scope in _walk(name, text, data, inputs, needs[name], returns):
            where = (job_name, index)
            if index == 0 or checked_out and checked_out[0] != job_name:
                checked_out = None
            item = _injection(name, text, data, job, where, step, scope) or _environment(name, text, data, job, where, step, scope)
            if item:
                item["step"] = index
                item["job"] = job_name
                items.append(item)
            if checked_out and _runs_code(step):
                items.append({**_checkout_item(name, text, job, *checked_out), "job": job_name, "step": checked_out[1]})
                checked_out = None
            risk = _takes_their_code(step, scope, text, where)
            category = "unsafe-checkout" if risk else "poisoned-artifact"
            risk = risk or _takes_their_build(step, scope)
            if risk and not checked_out:
                checked_out = (job_name, index, step, risk, category)
    return [i for i in items if i["path"] in chosen or any(c in " ".join(i["trace"]) for c in chosen)]


def _runs_code(step):
    return str(step.get("uses", "")).startswith("./") or bool(RUNS_CODE.search(str(step.get("run", "")))) \
        or "require('./" in str(step.get("with", "")) or 'require("./' in str(step.get("with", ""))


def _name(job_name, index, step):
    label = step.get("name") or step.get("id") or str(step.get("uses") or "").split("@")[0] or f"step {index + 1}"
    return f"{job_name} / {label}" if job_name else str(label)


def _impact(events):
    if events & OPEN:
        return "Anyone on GitHub can trigger this, and it runs with the workflow's own token and secrets.", "9.3"
    if events & CALLED:
        return "How bad this is depends on the workflow that calls this file.", "7.0"
    if "push" in events:
        return "A stranger's text gets here once their commit is merged, and it then runs with this repository's secrets.", "7.0"
    return ("Anyone can trigger this from a fork. Those runs normally get no secrets and a read-only token, so the damage "
            "is limited. From a branch in this repository it runs with the full token."), "5.0"


def _item(path, line, function, category, cwe, message, trace, events, guarded):
    impact, severity = _impact(events)
    return {"id": f"{path}:{function}:{category}", "path": path, "line": line, "function": function,
            "category": category, "cwe": cwe, "message": message, "tools": ["Pipeline Guard"], "kind": "pipeline",
            "trace": list(trace), "impact": impact, "severity": severity, "verdict": "real", "attack": None,
            "reason": "Its `if:` condition lets only people with write access through." if guarded else "",
            "note": "", "checks": {}, "fix": None, "status": "dismissed" if guarded else "no_fix"}


# --- script injection --------------------------------------------------------


def _injection(path, text, data, job, where, step, scope):
    found = _script(step)
    if not found:
        return None
    key, script = found
    language = _language(step, job, data)
    spans = [(m.start(), m.end(), m[1], scope.taint(m[1])) for m in EXPRESSION.finditer(script)]
    hits = [s for s in spans if s[3]]
    if language == "javascript":  # toJSON(...) outside quotes is always a plain JavaScript value
        hits = [s for s in hits if not (re.match(r"\s*toJSON\(", s[2], re.I) and
                                        (javascript_edits(script, [s[:2]], ["X"]) or [("", "", "")])[0][2].startswith("JSON.parse"))]
    again = []
    if language == "bash" and not hits and key == "run":
        again = _read_as_code(script, scope)
        if not again:
            return None
    elif not hits:
        return None
    first = hits[0][3] if hits else again[0][1]
    events = frozenset().union(*(h[3].events for h in hits)) if hits else first.events
    line = _line(text, where, key, script, hits[0][0] if hits else again[0][0])
    function = _name(*where, step)
    sources = ", ".join(dict.fromkeys(h[3].source for h in hits)) if hits else first.source
    item = _item(path, line, function, "workflow-injection", "CWE-94",
                 f"Text from {sources} becomes part of a {LANGUAGES.get(language, language)} script.",
                 first.trace + (f"{LANGUAGES.get(language, language)} script",), events, _guarded(events, job.get("if"), step.get("if")))
    if item["status"] == "dismissed":
        return item
    if again:
        item["note"] = NO_FIX.format("the command reads its text as code a second time")
        _prove_only(item, language, script, spans, scope)
        return item

    fixed = _rewrite(text, data, where, step, key, script, hits, scope, language, job)
    if isinstance(fixed, str):
        item["note"] = NO_FIX.format(fixed)
        _prove_only(item, language, script, spans, scope)
        return item
    new_text, new_script, names = fixed
    item["fix"] = {"code": "", "imports": [], "diff": diff(text, new_text, path),
                   "explanation": "The text now arrives in an environment variable, so it is always data and never code."}
    _prove(item, language, script, new_script, spans, names, scope)
    return item


def _read_as_code(script, scope):
    """Environment variables with outside text that eval, `bash -c` or ssh reads as code."""
    tainted = {name: t for name, t in scope.env.items() if t}
    spans = [(m.start(), m.end()) for m in re.finditer(r"\$\{?(\w+)\}?", script) if m[1] in tainted]
    places = bash_places(script, spans)
    return [(start, tainted[re.match(r"\$\{?(\w+)", script[start:])[1]])
            for (start, _), (place, quote) in zip(spans, places)
            if place in ("bare", "double") and is_reparsed(script, quote)]


def _rewrite(text, data, where, step, key, script, hits, scope, language, job):
    """(new file, new script, {expression: variable}) or the reason why there is none."""
    if str(step.get("uses", "")).split("@")[0].lower() in SCRIPT_INPUTS:
        return "this action may not pass environment variables on to the script"
    names, new_env = {}, {}
    workflow_env, job_env, step_env = (_mapping(x.get("env")) for x in (data, job, step))
    shell_env = {**workflow_env, **job_env, **step_env}
    for _, _, expression, _ in hits:
        expression = expression.strip()
        if expression in names:
            continue
        direct = re.fullmatch(r"env\.(\w+)", expression)
        same = next((n for n, v in shell_env.items() if re.sub(r"\s", "", str(v)) == "${{" + re.sub(r"\s", "", expression) + "}}"), None)
        if direct and (direct[1] in shell_env or scope.env.get(direct[1])):
            names[expression] = direct[1]
        elif same:
            names[expression] = same
        else:
            names[expression] = new = _variable(expression, {*shell_env, *new_env}, script)
            new_env[new] = "${{ " + expression + " }}"
    spans = [(start, end) for start, end, _, _ in hits]
    wanted = [names[h[2].strip()] for h in hits]
    by_start = {h[0]: h[3] for h in hits}
    if language == "bash":
        edits = []
        for (start, end), (place, quote), name in zip(spans, bash_places(script, spans), wanted):
            if place != "comment" and is_reparsed(script, quote):
                return "the command reads its text as code a second time"
            new = bash_variable(name, place)
            line = script[script.rfind("\n", 0, start) + 1:start]
            if place == "bare" and (by_start[start].source == CHANGED_FILES or re.search(r"\bfor\s+\w+\s+in\s[^;]*$", line)):
                new = f"${name}"  # a list: without quotes it still splits into words, and cannot become a command
            if not new:
                return "the text sits where the shell does not replace variables"
            if place == "single":  # leave out quotes that would be empty
                if quote == start - 1:
                    start, new = quote, new[1:]
                if script[end:end + 1] == "'":
                    end, new = end + 1, new[:-1]
            edits.append((start, end, new))
    elif language == "javascript":
        if any(JAVASCRIPT_REPARSED.search(script[max(script.rfind("\n", 0, s[0]), script.rfind(";", 0, s[0])) + 1:s[0]]) for s in spans):
            return "the command reads its text as code a second time"
        edits = javascript_edits(script, spans, wanted)
        if edits is None:
            return "the text sits inside a larger piece of JavaScript"
    elif language == "powershell":
        if any(POWERSHELL_REPARSED.search(script[script.rfind("\n", 0, s[0]) + 1:s[0]]) for s in spans):
            return "the command reads its text as code a second time"
        edits = powershell_edits(script, spans, wanted)
        if edits is None:
            return "the text sits where PowerShell does not replace variables"
    elif language == "python":
        edits = python_edits(script, spans, wanted)
        if edits is None or script.lstrip().startswith("from __future__"):
            return "the text is not inside a simple Python string"
    else:
        return f"{language} scripts are not rewritten"
    new_script = script
    for start, end, new in sorted(edits, reverse=True):
        new_script = new_script[:start] + new + new_script[end:]
    if language == "python" and not re.search(r"^import os\b", script, re.M):
        new_script = "import os\n" + new_script
    if language == "bash":
        outside = copy.copy(scope)
        outside.env = {**scope.env, **{names[h[2].strip()]: h[3] for h in hits}}
        new_script = _one_line(new_script, outside, language) or new_script
    new_text = _edit_yaml(text, data, where, key, script, new_script, new_env)
    return (new_text, new_script, names) if new_text else "the YAML around it has an unusual layout"


def _variable(expression, taken, script):
    parts = [p for p in re.sub(r"[^\w.]", "", re.sub(r"\[.*?\]", "", re.split(r"[\s,)|&]", re.sub(r"^\w+\(", "", expression))[0])
                               .replace("-", "_")).split(".") if p not in ("github", "event", "outputs", "steps", "needs", "inputs", "")]
    name = re.sub(r"\W", "_", "_".join(parts[-2:])).upper().replace("PULL_REQUEST", "PR") or "VALUE"
    if name[0].isdigit() or name.startswith("GITHUB_"):
        name = "INPUT_" + name
    base, n = name, 2
    while name in taken or re.search(rf"\b{name}\b", script) or name in ("PATH", "HOME", "SHELL", "USER", "ENV"):
        name, n = f"{base}_{n}", n + 1
    return name


def _edit_yaml(text, data, where, key, script, new_script, new_env):
    """Change one step in the text, and keep every other character. None if the result is not exactly that."""
    try:
        step = _step_node(yaml.compose(text, yaml.BaseLoader), where)
        pairs = {k.value: (k, v) for k, v in step.value}
        if step.flow_style:
            return None
        value = pairs[key][1] if key == "run" else dict((k.value, v) for k, v in pairs["with"][1].value)["script"]
        start, end = value.start_mark.index, value.end_mark.index
        newline = "\r\n" if "\r\n" in text else "\n"
        edits = []
        if value.style == "|":
            old, new = script.split("\n"), new_script.split("\n")
            added = new.pop(0) if len(new) == len(old) + 1 else None
            if len(old) != len(new):
                return None
            raw = text[start:end].split("\n")
            skip = next(i for i in range(1, len(raw)) if raw[i].strip()) if any(line.strip() for line in raw[1:]) else 1
            skip = 1 if not old[0].strip() else skip
            for i, (a, b) in enumerate(zip(old, new)):
                if a != b:
                    line = raw[skip + i]
                    at = line.find(a)
                    if at < 0:
                        return None
                    raw[skip + i] = line[:at] + b + line[at + len(a):]
            if added:
                first = raw[skip]
                raw.insert(skip, first[:len(first) - len(first.lstrip())] + added + ("\r" if first.endswith("\r") else ""))
            edits.append((start, end, "\n".join(raw)))
        else:
            column = (pairs[key][0] if key == "run" else pairs["with"][1].value[0][0]).start_mark.column
            block = "|-" + "".join(newline + " " * (column + 2) + line if line else newline for line in new_script.split("\n"))
            plain = new_script if "\n" not in new_script else block
            edits.append((start, end, plain))
        if new_env:
            if "env" in pairs:
                env = pairs["env"][1]
                if not isinstance(env, yaml.MappingNode) or env.flow_style or not env.value:
                    return None
                at, column = env.value[0][0].start_mark.index, env.value[0][0].start_mark.column
                edits.append((at, at, "".join(f"{n}: {v}{newline}{' ' * column}" for n, v in new_env.items())))
            else:
                anchor = pairs["run"][0] if key == "run" else pairs["with"][0]
                at, column = anchor.start_mark.index, anchor.start_mark.column
                lines = "".join(f"{newline}{' ' * (column + 2)}{n}: {v}" for n, v in new_env.items())
                edits.append((at, at, f"env:{lines}{newline}{' ' * column}"))
        expected = copy.deepcopy(data)
        target = _step_data(expected, where)
        if key == "run":
            target["run"] = new_script
        else:
            target["with"]["script"] = new_script
        if new_env:
            target["env"] = {**_mapping(target.get("env")), **new_env}
        options = [edits] if value.style == "|" else [edits, [(start, end, block), *edits[1:]]]
        for option in options:
            result = text
            for a, b, new in sorted(option, reverse=True):
                result = result[:a] + new + result[b:]
            try:
                if yaml.load(result, yaml.BaseLoader) == expected:
                    return result
            except yaml.YAMLError:
                continue
    except (yaml.YAMLError, KeyError, IndexError, StopIteration, AttributeError, TypeError, ValueError):
        pass
    return None


def _step_data(data, where):
    job, index = where
    return (data["jobs"][job] if job else data["runs"])["steps"][index]


def _step_node(root, where):
    def child(node, name):
        return next(v for k, v in node.value if k.value == name)
    job, index = where
    return child(child(child(root, "jobs"), job) if job else child(root, "runs"), "steps").value[index]


def _line(text, where, key, script, position):
    try:
        pairs = {k.value: v for k, v in _step_node(yaml.compose(text, yaml.BaseLoader), where).value}
        value = pairs["run"] if key == "run" else {k.value: v for k, v in pairs["with"].value}[key]
        line = value.start_mark.line + 1
        return line + 1 + script.count("\n", 0, position) if value.style in ("|", ">") else line
    except (yaml.YAMLError, KeyError, StopIteration, AttributeError, TypeError):
        return 1


# --- the dry run -------------------------------------------------------------


def _value(expression, payload):
    """What GitHub pastes in when the outside text is the payload."""
    if not re.match(r"\s*toJSON\(", expression, re.I):
        return payload
    whole = any(as_json and not source_of(path, False, {"composite"}) for path, as_json in references(expression))
    return json.dumps({"text": payload} if whole else payload, indent=2, ensure_ascii=False)


def _fill(script, spans, payload):
    for start, end, expression, taint in sorted(spans, key=lambda s: s[0], reverse=True):
        script = script[:start] + (_value(expression, payload) if taint else "x") + script[end:]
    return script


def _env(scope, payload, names=None):
    env = {name: payload if taint else "x" for name, taint in scope.env.items() if re.fullmatch(r"[A-Za-z_]\w*", name)}
    env.pop("PATH", None)
    return {**env, **{name: _value(expression, payload) for expression, name in (names or {}).items()}}


def _several_lines(spans, scope):
    taints = [s[3] for s in spans if s[3]] or [t for t in scope.env.values() if t]
    return any(SEVERAL_LINES.search(t.source) for t in taints)


def _record(item, language, payload):
    item["checks"]["attack_worked_before"] = True
    item["attack"] = {"outcome": "worked", "proof": PROOF[language], "request": payload.replace(MARK, "your-command").strip()}


def _prove_only(item, language, script, spans, scope):
    if language in PROOF:
        texts = payloads(language, script, _several_lines(spans, scope))
        results = replay(language, [(_fill(script, spans, p), _env(scope, p)) for p in texts]) or []
        worked = [p for p, result in zip(texts, results) if result[0]]
        if worked:
            _record(item, language, worked[0])


def _prove(item, language, script, new_script, spans, names, scope):
    """Try every payload on the old and the new script, and a harmless value on both."""
    left = [(m.start(), m.end(), m[1], None) for m in EXPRESSION.finditer(new_script)]
    texts = payloads(language, script, _several_lines(spans, scope))
    plain = '{"a": 1}' if language == "javascript" and new_script.count("JSON.parse(process.env") > script.count("JSON.parse(process.env") else "hello-world"
    jobs = [(_fill(script, spans, p), _env(scope, p)) for p in [*texts, plain]] \
        + [(_fill(new_script, left, ""), _env(scope, p, names)) for p in [*texts, plain]]
    results = replay(language, jobs)
    if results is None:
        item["status"] = "partly_checked"
        item["note"] = f"Followed from source to script, but not replayed, because this machine cannot replay {LANGUAGES[language]}."
        return
    before, after = results[:len(texts) + 1], results[len(texts) + 1:]
    worked = [p for p, result in zip(texts, before) if result[0]]
    if not worked:
        item["status"] = "partly_checked"
        item["note"] = "The replay did not get our command to run, for example because a condition came first. Check this one yourself."
        return
    _record(item, language, worked[0])
    item["checks"]["attack_blocked_after"] = all(ran is not None and not hit for hit, ran in after)
    item["checks"]["same_commands"] = None not in (before[-1][1], after[-1][1]) and _same(before[-1][1], after[-1][1], "toJSON" in script)
    item["status"] = "proven" if item["checks"]["attack_blocked_after"] and item["checks"]["same_commands"] else "rejected"
    if item["status"] == "rejected":
        item["note"] = "The text itself decides which command runs, so moving it is not enough. Choose from a fixed list instead." \
            if not item["checks"]["attack_blocked_after"] else "The rewritten script would run different commands, so it is not shown."


def _same(before, after, json_text=False):
    """Loop headers are shown as written, not as run, so they are left out, and so is the removal of line breaks.

    Without quotes, the shell drops the quotes inside JSON. Keeping them is the better result.
    """
    ran = lambda lines: [re.sub(r"[\"'\\\s]", "", line) if json_text else line for line in lines
                         if not re.match(r"\++ (?:for |tr -d '\\r\\n'$)", line)]
    return sorted(ran(before)) == sorted(ran(after))  # parts of a pipe start in any order


# --- planting environment variables ------------------------------------------


def _environment(path, text, data, job, where, step, scope):
    """Text with a line break, written to GITHUB_ENV, can set any variable for the steps that follow."""
    found = _script(step)
    if not found or _language(step, job, data) != "bash":
        return None
    script = found[1]
    writes = [w for w in _flows(script, scope, "bash")[2] if SEVERAL_LINES.search(w[2].source) or w[1] == "PATH"]
    if not writes:
        return None
    path_write = next((w for w in writes if w[1] == "PATH"), None)
    planted = _plants(_stand_in(script, scope), scope)
    if not path_write and not planted:
        return None
    number, name, taint = path_write or writes[0]
    item = _item(path, _line(text, where, "run", script, sum(len(x) + 1 for x in script.split("\n")[:number])), _name(*where, step),
                 "environment-injection", "CWE-77",
                 f"Text from {taint.source} decides where later steps look for programs." if path_write else
                 f"Text from {taint.source} is written to GITHUB_ENV. With a line break in it, it can set any variable for the steps "
                 "that follow, and some variables make programs run other code.",
                 taint.trace + ("GITHUB_PATH" if path_write else f"GITHUB_ENV {name}",), taint.events,
                 _guarded(taint.events, job.get("if"), step.get("if")))
    if item["status"] == "dismissed":
        return item
    if path_write:
        item["note"] = "There is no safe automatic rewrite here. Never add a folder that outside text chooses to GITHUB_PATH."
        return item
    item["checks"]["attack_worked_before"] = True
    item["attack"] = {"outcome": "worked", "proof": "In a dry run of this script, an extra variable was set", "request": planted.replace(PLANT, "ANY_VARIABLE=any value")}
    new_script = _one_line(script, scope, "bash")
    new_text = new_script and _edit_yaml(text, data, where, "run", script, new_script, {})
    if not new_text:
        item["note"] = "There is no safe automatic rewrite here. Remove line breaks first, or end the block with a random word instead of a fixed one."
        return item
    item["fix"] = {"code": "", "imports": [], "diff": diff(text, new_text, path),
                   "explanation": "Line breaks are removed first, so the text can only fill the one variable it is meant for."}
    plain = lambda s: dry_output(TO_ENV.sub("", _fill(_stand_in(s, scope), _spans(_stand_in(s, scope)), "")), {**_env(scope, "hello-world"), "DEVGUARD_TEXT": "hello-world"})
    item["checks"]["attack_blocked_after"] = not _plants(_stand_in(new_script, scope), scope)
    item["checks"]["same_commands"] = plain(script) == plain(new_script)
    item["status"] = "proven" if item["checks"]["attack_blocked_after"] and item["checks"]["same_commands"] else "rejected"
    return item


PLANT = "DEVGUARD_PLANTED=1"
JOIN = "tr -d '\\r\\n'"


def _spans(script):
    return [(m.start(), m.end(), m[1], None) for m in EXPRESSION.finditer(script)]


def _plants(script, scope):
    """The text that sets an extra variable when this script writes it to GITHUB_ENV, or None."""
    words = dict.fromkeys(re.findall(r"<<-?\s*['\"\\]?([\w.-]+)", script))
    for planted in [f"x\n{PLANT}", *(f"x\n{word}\n{PLANT}" for word in words)]:
        output = dry_output(TO_ENV.sub("", _fill(script, _spans(script), "")), {**_env(scope, planted), "DEVGUARD_TEXT": planted})
        end = None
        for line in output.splitlines():
            if end is not None:
                end = None if line == end else end
            elif line == PLANT:
                return planted
            elif match := re.match(r"[\w-]+<<(.+)", line):
                end = match[1]
    return None


def _commands(line):
    """(start, end) of each outermost $(...) in a line."""
    found, depth, start = [], 0, 0
    for i, char in enumerate(line):
        if char == "(" and (depth or line[i - 1:i] == "$"):
            start, depth = (i - 1, 1) if not depth else (start, depth + 1)
        elif char == ")" and depth:
            depth -= 1
            if not depth:
                found.append((start, i + 1))
    return found


def _brings_text(command, scope):
    return bool(GETS_TEXT.search(command) or LISTS_FILES.search(command) or "GITHUB_EVENT_PATH" in command
                or scope.artifact and (READS_FILE.search(command) or JOIN + " <" in command or re.search(r"\bgit\s+(?:log|show)\b.*%(?:s|B|b)", command)))


def _stand_in(script, scope):
    """The script with commands that fetch outside text replaced by a variable that holds it."""
    lines = []
    for line in script.split("\n"):
        for start, end in reversed(_commands(line)):
            command = line[start:end]
            if _brings_text(command, scope):
                one = re.search(r"\b(?:head|tail)\s+(?:-n\s*)?-?1\b", command)
                rest = [part.strip() for part in command[:-1].split("|")[1:]]  # tr is real in the dry run
                changes = all(re.fullmatch(r"tr( -\w+)*( ('[^']*'|\"[^\"$`]*\")){1,2}", part) for part in rest)
                joined = "$(" + " | ".join(['printf %s "$DEVGUARD_TEXT"', *(rest if changes else [JOIN] if JOIN in command else [])]) + ")"
                line = line[:start] + ("x" if one else joined) + line[end:]
        if scope.artifact and (match := re.match(r"(\s*)cat\s+[^<|>]+", line)):
            line = match[1] + 'printf "%s\\n" "$DEVGUARD_TEXT" ' + line[match.end():]
        lines.append(line)
    return "\n".join(lines)


def _one_line(script, scope, language):
    """The script with line breaks removed from outside text before it reaches GITHUB_ENV, or None if nothing changed."""
    lines = script.split("\n")
    writes = {number for number, name, taint in _flows(script, scope, language)[2] if SEVERAL_LINES.search(taint.source) and name not in ("PATH", "*")}
    for number in writes:
        line = lines[number]
        if not re.search(r"\b(?:echo|printf)\b[^=]*=", line):
            continue
        for start, end in reversed(_commands(line)):
            command = line[start:end]
            if match := re.fullmatch(r"\$\(\s*<\s*([^|;&]+?)\s*\)", command):
                command = f"$({JOIN} < {match[1]})"
            elif _brings_text(command, scope) or "$" in command[1:]:
                command = command[:-1].rstrip() + f" | {JOIN})"
            line = line[:start] + command + line[end:]
        inside = _commands(line)
        for match in reversed(list(re.finditer(r"\$\{(\w+)\}|\$(\w+)", line))):
            name = match[1] or match[2]
            if name.startswith("GITHUB_") or any(a <= match.start() < b for a, b in inside):
                continue
            line = line[:match.start()] + f"${{{name}//[$'\\r\\n']/ }}" + line[match.end():]
        lines[number] = line
    result = "\n".join(lines)
    return result if result != script else None


# --- running a stranger's code -----------------------------------------------


def _written_out(text, scope):
    """The text with environment variables replaced by what the file sets them to."""
    for _ in range(2):
        text = re.sub(r"\$\{\{\s*env\.(\w+)\s*\}\}|\$\{(\w+)\}|\$(\w+)", lambda m: scope.raw.get(m[1] or m[2] or m[3], m[0]), text)
    return text


def _takes_their_build(step, scope):
    """Why this step puts files from a stranger's build among the workflow's own files, or None."""
    if "workflow_run" not in scope.events and not ("dawidd6/" in str(step.get("uses", "")) and scope.events & OPEN):
        return None
    uses, run, settings = str(step.get("uses", "")).split("@")[0], str(step.get("run", "")), _mapping(step.get("with"))
    ours = uses == "actions/download-artifact" and not (settings.get("run-id") or settings.get("github-token"))
    if "download-artifact" in uses and not ours and not uses.startswith("."):
        folder = str(settings.get("path", ""))
    elif match := re.search(r"\bgh run download\b.*?(?:(?:-D|--dir)[ =](\S+))?\s*$", run, re.M):
        folder = match[1] or ""
    elif re.search(r"\bgh api\b[^\n]*(?:artifacts?/|artifacts_url|/zip\b)", run) or "artifacts_url" in run:
        folder = ""
    elif "downloadArtifact" in str(settings.get("script", "")):
        folder = ""
    else:
        return None
    if re.match(r"[\"']?(?:/tmp|\$\{\{\s*runner\.temp|\$\{?RUNNER_TEMP)", folder):
        return None
    return "the files of a pull request's build land among this workflow's own files and can replace them", scope.events & OPEN


def _takes_their_code(step, scope, text, where):
    """Why this step puts a stranger's code on a machine that holds secrets, or None."""
    events = scope.events & {"pull_request_target", "workflow_run", "issue_comment", "composite"}
    if not events:
        return None
    run = _written_out(str(step.get("run", "")), scope)
    if FETCHES_THEIRS.search(run):
        return "a command downloads the pull request's code", events
    action, _, version = str(step.get("uses", "")).partition("@")
    settings = _mapping(step.get("with"))
    ref = _written_out(f"{settings.get('ref', '')} {settings.get('repository', '')}", scope)
    if action.lower() != "actions/checkout" or not (THEIR_CODE.search(ref) or scope.text(ref)
                                                    or any(f"steps.{s}.outputs" in ref.lower() for s in scope.heads)):
        return None
    if settings.get("allow-unsafe-pr-checkout") == "true":
        return "it switches off the protection in actions/checkout", events
    if "issue_comment" in events:
        return "the protection in actions/checkout does not cover issue_comment", {"issue_comment"}
    pinned = re.fullmatch(r"[0-9a-f]{40}", version)
    if pinned:
        comment = re.search(re.escape(version) + r"\s*#\s*v?(\d+)(?:\.(\d+))?", text)
        if not comment:
            return "actions/checkout is pinned to a commit that may be older than its protection of July 2026", events
        major, minor = int(comment[1]), comment[2]
        if major >= 7 or (minor and int(minor) >= PATCHED.get(major, 10 ** 9)):
            return None
        return f"actions/checkout is pinned to v{comment[1]}{'.' + minor if minor else ''}, older than its protection of July 2026", events
    if match := re.fullmatch(r"v(\d+)(?:\.(\d+)(?:\.\d+)?)?", version):
        major = int(match[1])
        if major == 1 or (match[2] and major < 7 and int(match[2]) < PATCHED.get(major, 0)):
            return f"actions/checkout {version} is older than its protection of July 2026", events
    return None


def _checkout_item(path, text, job, job_name, index, step, risk, category):
    why, events = risk
    try:
        line = _step_node(yaml.compose(text, yaml.BaseLoader), (job_name, index)).start_mark.line + 1
    except (yaml.YAMLError, StopIteration, AttributeError):
        line = 1
    build = category == "poisoned-artifact"
    item = _item(path, line, _name(job_name, index, step), category, "CWE-829",
                 "This job downloads files that a stranger's pull request built, and then runs code next to them." if build else
                 "This job downloads a stranger's code and then runs it.",
                 ("files from a pull request's build" if build else "the pull request's code", _name(job_name, index, step), "a later step runs it"), frozenset(events),
                 _guarded(events, job.get("if"), step.get("if")))
    if item["status"] != "dismissed":
        item["note"] = (f"Why it is open: {why}. Download them to a folder under runner.temp, and read them only as data."
                        if build else f"Why it is open: {why}. Run the pull request's code in a separate workflow for pull_request "
                        "without secrets, and keep this one for the steps that need them.")
    return item
