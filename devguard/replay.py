"""Try hostile text on a script in each language, without carrying the script out.

Bash        runs in a restricted shell where no real program exists (see shell.py).
JavaScript  runs in Node with a fake GitHub client, and with no right to write files or start programs.
Python and PowerShell scripts are only read: a command counts when their own parser sees one.

Every function takes [(script, environment)] and returns [(our command got in, what the script does)], or None.
"""
import ast
import json
import os
import re
import shutil
import subprocess
import tempfile
from functools import lru_cache
from pathlib import Path

from .shell import MARK, dry_run

CALL = f"{MARK}()"
PAYLOADS = {
    "javascript": [f'"+{CALL}+"', f"'+{CALL}+'", f"${{{CALL}}}", f'";{CALL};//', f"';{CALL};//", f"*/{CALL}/*", CALL, f"$({MARK})"],
    "python": [f'"+{CALL}+"', f"'+{CALL}+'", f'"""+{CALL}+"""', f"'''+{CALL}+'''", f"{{{CALL}}}", CALL, f'";{CALL}#', f"';{CALL}#",
               f"$({MARK})"],
    "powershell": [f"$({MARK})", f'";{MARK};"', f"';{MARK};'", f";{MARK};", MARK],
}
# For text that can have several lines.
LONG_PAYLOADS = {
    "javascript": [f"\n{CALL}\n"], "python": [f"\n{CALL}\n"],
    "powershell": [f'\n"@\n{MARK}\n@"\n', f"\n'@\n{MARK}\n@'\n", f"\n{MARK}\n"],
}
PROOF = {
    "bash": "In a dry run of this script, our command ran",
    "javascript": "In a replay with a fake GitHub client, our command ran",
    "python": "Python read our text as a command (the script was not run)",
    "powershell": "PowerShell read our text as a command (the script was not run)",
}

NODE = r"""
const vm = require('vm');
let input = '';
process.stdin.on('data', d => input += d).on('end', async () => {
  const results = [];
  for (const {script, env} of JSON.parse(input)) {
    let hit = false;
    const calls = [];
    const show = v => typeof v === 'function' ? '<' + (v.fakeName || 'function') + '>' : v;
    const text = args => { try { return JSON.stringify(args, (k, v) => show(v)); } catch { return '?'; } };
    const fake = name => new Proxy(function () {}, {
      get: (t, key) => key === 'then' ? undefined : key === 'fakeName' ? name : key === 'length' ? 0
        : key === Symbol.toPrimitive ? () => 'x' : key === Symbol.iterator ? function* () {}
        : key === 'toString' || key === 'toJSON' ? () => 'x' : typeof key === 'symbol' ? undefined : fake(name + '.' + key),
      apply: (t, self, args) => {
        const said = text(args);
        if (calls.length < 500) calls.push(name + said);
        if (/child_process.*\.exec(Sync)?$/.test(name) && said.includes('MARK')) hit = true;
        return fake(name + '()');
      },
      construct: (t, args) => fake('new ' + name), set: () => true, has: () => true,
    });
    const box = {process: {env}, MARK: () => { hit = true; return 'x'; }, require: n => fake('require(' + n + ')'),
                 setTimeout: f => f(), Buffer: fake('Buffer'), URL: fake('URL')};
    for (const n of ['github', 'octokit', 'context', 'core', 'glob', 'io', 'exec', 'fetch', 'console', '__original_require__']) box[n] = fake(n);
    try {
      const run = vm.runInNewContext('(async () => {' + script + '\n})', box, {timeout: 1000});
      await run();
    } catch (error) { calls.push('stopped: ' + (error && error.name)); }
    results.push([hit, calls]);
  }
  process.stdout.write(JSON.stringify(results));
});
""".replace("MARK", MARK)

POWERSHELL = r"""
$jobs = [Console]::In.ReadToEnd() | ConvertFrom-Json
$results = foreach ($job in $jobs) {
  $tokens = $null; $errors = $null
  $tree = [System.Management.Automation.Language.Parser]::ParseInput($job.script, [ref]$tokens, [ref]$errors)
  $names = @($tree.FindAll({ $args[0] -is [System.Management.Automation.Language.CommandAst] }, $true) |
    ForEach-Object { [string]$_.GetCommandName() })
  @{ names = $names; errors = $errors.Count }
}
ConvertTo-Json -InputObject @($results) -Depth 5 -Compress
"""
RUNS_TEXT = {"eval", "exec", "os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput"}


def payloads(language, script, several_lines):
    if language == "bash":
        from .shell import PAYLOADS as simple
        words = dict.fromkeys(re.findall(r"<<-?\s*['\"\\]?([\w.-]+)", script)) if several_lines else ()
        return simple + [f"\n{word}\n{simple[-1]}\n" for word in words]
    return PAYLOADS[language] + (LONG_PAYLOADS[language] if several_lines else [])


def replay(language, jobs):
    """Results for each job, or None when this language cannot be tried on this machine."""
    results = {"bash": _bash, "javascript": _javascript, "python": _python, "powershell": _powershell}[language](jobs)
    return results if results and len(results) == len(jobs) else None


def _bash(jobs):
    return [dry_run(script, env) or (False, None) for script, env in jobs] if os.path.exists("/bin/bash") else None


def _program(command, jobs, **settings):
    data = json.dumps([{"script": script, "env": env} for script, env in jobs])
    try:
        with tempfile.TemporaryDirectory() as tmp:
            done = subprocess.run(command, input=data, capture_output=True, text=True, encoding="utf-8", timeout=60, cwd=tmp,
                                  env={"PATH": os.environ.get("PATH", ""), "HOME": tmp, **settings}, start_new_session=True)
        return json.loads(done.stdout)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None


@lru_cache
def _node():
    node = shutil.which("node")
    for option in ("--permission", "--experimental-permission") if node else ():
        try:
            if subprocess.run([node, option, "-e", "0"], capture_output=True, timeout=20).returncode == 0:
                return [node, option, "--no-warnings", "-e", NODE]
        except (OSError, subprocess.TimeoutExpired):
            pass
    return None


def _javascript(jobs):
    return _node() and _program(_node(), jobs)


def _powershell(jobs):
    shell = shutil.which("pwsh")
    found = shell and _program([shell, "-NoProfile", "-NonInteractive", "-Command", POWERSHELL], jobs,
                               DOTNET_SYSTEM_GLOBALIZATION_INVARIANT="1", POWERSHELL_TELEMETRY_OPTOUT="1")
    if not found:
        return None
    results = []
    for (script, env), seen in zip(jobs, found):
        names = [n for n in seen["names"] or []]
        # With a harmless value, the old and the new script may differ only in how the text is joined.
        for name, value in env.items():
            script = re.sub(rf"\$\{{env:{name}\}}|\$env:{name}\b", lambda _: value, script)
        results.append((MARK in names, [*names, re.sub(r"['\"()+\s]", "", script)]))
    return results


def _python(jobs):
    return [_read_python(script, env) for script, env in jobs]


class _Values(ast.NodeTransformer):
    """Put the environment's text where the script reads it, and join neighbouring text."""

    def __init__(self, env):
        self.env = env

    def visit_Subscript(self, node):
        self.generic_visit(node)
        if ast.unparse(node.value) == "os.environ" and isinstance(node.slice, ast.Constant) and node.slice.value in self.env:
            return ast.Constant(self.env[node.slice.value])
        return node

    def visit_BinOp(self, node):
        self.generic_visit(node)
        if isinstance(node.op, ast.Add) and all(isinstance(x, ast.Constant) and isinstance(x.value, str) for x in (node.left, node.right)):
            return ast.Constant(node.left.value + node.right.value)
        return node

    def visit_JoinedStr(self, node):
        self.generic_visit(node)
        values = []
        for part in node.values:
            if isinstance(part, ast.FormattedValue) and isinstance(part.value, ast.Constant) and part.conversion == -1 and not part.format_spec:
                part = ast.Constant(str(part.value.value))
            if values and isinstance(part, ast.Constant) and isinstance(values[-1], ast.Constant):
                values[-1] = ast.Constant(values[-1].value + part.value)
            else:
                values.append(part)
        return ast.JoinedStr(values)


def _read_python(script, env):
    try:
        tree = _Values(env).visit(ast.parse(script))
    except (SyntaxError, ValueError, RecursionError):
        return False, ["syntax error"]
    hit = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = ast.unparse(node.func)
            shell = name in RUNS_TEXT or any(k.arg == "shell" and getattr(k.value, "value", None) is True for k in node.keywords)
            inside = any(isinstance(n, ast.Constant) and MARK in str(n.value) for a in node.args for n in ast.walk(a))
            hit = hit or name == MARK or (shell and inside)
    body = [ast.dump(n) for n in tree.body if ast.unparse(n) != "import os"]
    return hit, body


def python_edits(script, spans, names):
    """(new script without the imports it needs, edits) as [(start, end, text)], or None when it is not safe."""
    hidden = script
    for (start, end), name in zip(spans, names):
        hidden = hidden[:start] + ("DG" + "x" * (end - start))[:end - start] + hidden[end:]
    try:
        tree = ast.parse(hidden)
    except (SyntaxError, ValueError):
        return None
    lines = hidden.splitlines(keepends=True)
    starts = [0]
    for line in lines:
        starts.append(starts[-1] + len(line))
    if not hidden.isascii():  # Python counts columns in bytes
        return None
    place = lambda node: (starts[node.lineno - 1] + node.col_offset, starts[node.end_lineno - 1] + node.end_col_offset)
    strings = [(*place(n), isinstance(n, ast.JoinedStr)) for n in ast.walk(tree)
               if isinstance(n, ast.JoinedStr) or (isinstance(n, ast.Constant) and isinstance(n.value, (str, bytes)))]
    edits = []
    for (start, end), name in zip(spans, names):
        value = f'os.environ["{name}"]'
        around = sorted((s for s in strings if s[0] < start and end < s[1]), key=lambda s: s[1] - s[0])
        if not around:
            return None
        first, last, formatted = next((s for s in around if s[2]), around[0])
        text = script[first:last]
        opening = re.match(r"([A-Za-z]*)('''|\"\"\"|'|\")", text)
        if not opening or "b" in opening[1].lower():
            return None
        quote = opening[2]
        if first + opening.end() == start and script[end:last] == quote and not formatted:
            edits.append((first, last, value))
        elif formatted:
            if quote[0] == '"':
                value = value.replace('"', "'")
            edits.append((start, end, "{" + value + "}"))
        elif quote == '"' or quote == "'":
            edits += [(first, first, "("), (start, end, f"{quote} + {value} + {opening[1]}{quote}"), (last, last, ")")]
        else:
            return None
    return sorted(set(edits))


def powershell_edits(script, spans, names):
    """[(start, end, text)], or None when one cannot be replaced safely."""
    at = dict(zip([s[0] for s in spans], zip([s[1] for s in spans], names)))
    edits, i, mode, opened = [], 0, None, 0
    while i < len(script):
        if i in at:
            end, name = at[i]
            if mode in (None, "#", "<#"):
                edits.append((i, end, f"$env:{name}"))
            elif mode in ('"', '@"'):
                edits.append((i, end, f"${{env:{name}}}"))
            elif mode == "'" and opened + 1 == i and script[end:end + 1] == "'":
                edits.append((opened, end + 1, f"$env:{name}"))
            elif mode == "'":
                close = script.find("'", end)
                if close < 0 or script[close + 1:close + 2] == "'" or any(close > s > i for s in at):
                    return None
                edits += [(opened, opened, "("), (i, end, f"' + $env:{name} + '"), (close + 1, close + 1, ")")]
            else:
                return None
            i = end
            continue
        two, char = script[i:i + 2], script[i]
        if mode is None:
            if two in ('@"', "@'", "<#"):
                mode, i = two, i + 1
            elif char in "\"'#":
                mode, opened = char, i
            elif char == "`":
                i += 1
        elif (mode == "#" and char == "\n") or (mode == "<#" and two == "#>") or (mode[0] == "@" and script[i - 1] == "\n" and two == mode[1] + "@"):
            i += 0 if mode == "#" else 1
            mode = None
        elif mode == '"' and char == "`":
            i += 1
        elif mode == char and mode in "\"'":
            mode = None
        i += 1
    return sorted(edits) if edits else None
