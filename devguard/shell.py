"""Understand just enough Bash and JavaScript to replace text inside a script safely,
and run a Bash script without letting it do anything.
"""
import re
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path

MARK = "devguard_mark"
# Each payload runs the marker command in one place where input can land. None has a space,
# so every one is also a valid branch name.
PAYLOADS = [f"$({MARK})", f"`{MARK}`", f'";{MARK};#', f"';{MARK};#", f"'$({MARK})'", f"x;{MARK};x", MARK]
# These read their text as code again, so quoting the input does not help.
REPARSED = re.compile(r"(?:^|[\s;|&(])(?:eval|ssh|(?:ba|da|z|k)?sh\s+(?:-\w+\s+)*-\w*c|python[\d.]*\s+-c|node\s+(?:-e|-p|--eval)"
                      r"|perl\s+-\w*e|ruby\s+-e|(?:pwsh|powershell)\s+-c\w*|osascript\s+-e)(?=\s|$)")


def bash_places(script, spans):
    """Where each span sits in a Bash script: (place, start of the outermost quote around it).

    Places: bare, double, single, comment, heredoc, or other when replacing it is not safe.
    """
    at = {start: end for start, end in spans}
    found, stack, heredocs = {}, [["cmd", 0]], []
    i, n = 0, len(script)
    word_start = True
    while i < n:
        mode, opened = stack[-1]
        quote = next((s[1] for s in stack if s[0] in ("double", "single")), i)
        char = script[i]
        if i in at:
            found[i] = ({"cmd": "bare", "backtick": "bare", "double": "double", "single": "single"}.get(mode, "other"), quote)
            i, word_start = at[i], False
            continue
        if mode == "single":
            if char == "'":
                stack.pop()
            i += 1
            continue
        if char == "\\":
            i, word_start = i + 2, False
            continue
        if mode == "double" and char == '"':
            stack.pop()
            i += 1
            continue
        if script.startswith("$((", i):
            stack.append(["arith", i])
            i += 3
            continue
        if mode == "arith":
            if script.startswith("))", i):
                stack.pop()
                i += 2
            else:
                i += 1
            continue
        if script.startswith("$(", i):
            stack.append(["cmd", i])
            i, word_start = i + 2, True
            continue
        if script.startswith("${", i):
            stack.append(["brace", i])
            i += 2
            continue
        if char == "`":
            if mode == "backtick":
                stack.pop()
            else:
                stack.append(["backtick", i])
            i, word_start = i + 1, True
            continue
        if mode == "brace":
            if char == "}":
                stack.pop()
            elif char == '"':
                stack.append(["double", i])
            i += 1
            continue
        if mode == "double":
            i += 1
            continue
        # Plain command text from here on.
        if char in "'\"":
            stack.append(["single" if char == "'" else "double", i])
            i, word_start = i + 1, False
        elif char == "#" and word_start:
            end = script.find("\n", i)
            end = n if end < 0 else end
            for start in at:
                if i < start < end:
                    found[start] = ("comment", i)
            i = end
        elif script.startswith("<<<", i):
            i += 3
        elif (match := re.compile(r"<<(-?)\s*(['\"\\]?)([\w.-]+)['\"]?").match(script, i)):
            heredocs.append((match[3], bool(match[2]), bool(match[1])))
            i = match.end()
        elif char == "\n" and heredocs:
            i += 1
            for word, quoted, tabs in heredocs:
                while i < n:
                    end = script.find("\n", i)
                    end = n if end < 0 else end
                    for start in at:
                        if i <= start < end:
                            found[start] = ("other" if quoted else "heredoc", start)
                    line = script[i:end]
                    i = end + 1
                    if (line.lstrip("\t") if tabs else line) == word:
                        break
            heredocs, word_start = [], True
        else:
            if char == "(":
                stack.append(["cmd", i])
            elif char == ")" and len(stack) > 1 and mode == "cmd":
                stack.pop()
            word_start = char in " \t\n;|&()"
            i += 1
    return [found.get(start, ("other", start)) for start, _ in spans]


def is_reparsed(script, position):
    """Whether the command around this position treats its arguments as code again."""
    start = max(script.rfind("\n", 0, position), script.rfind(";", 0, position)) + 1
    while start > 1 and script[:start - 1].endswith("\\"):  # a line continued with a backslash
        start = script.rfind("\n", 0, start - 1) + 1
    return bool(REPARSED.search(script[start:position]))


def bash_variable(name, place):
    """The safe way to read a variable in this place, or None."""
    return {"bare": f'"${name}"', "double": f"${{{name}}}", "single": f"'\"${name}\"'",
            "comment": name, "heredoc": f"${{{name}}}"}.get(place)


def javascript_edits(script, spans, names):
    """(start, end, new text) for each span, or None when one cannot be replaced safely."""
    at, edits = dict(zip([s[0] for s in spans], zip([s[1] for s in spans], names))), []
    i, n, quote, opened = 0, len(script), None, 0
    while i < n:
        if i in at:
            end, name = at[i]
            value = f"process.env.{name}"
            if quote is None:
                edits.append((i, end, f"JSON.parse({value})"))  # without quotes, the text had to be a plain value
            elif quote == "`":
                edits.append((i, end, f"${{{value}}}"))
            elif quote in ("//", "/*"):
                edits.append((i, end, name))
            elif i == opened + 1 and script[end:end + 1] == quote:
                edits.append((opened, end + 1, value))
            else:
                close = re.compile(r"(?:\\.|[^\\" + quote + r"\n])*" + quote).match(script, end)
                before = script[:opened].rstrip()
                after = script[close.end():].lstrip()[:1] if close else "."
                new_line = close and re.match(r"[ \t]*(?://.*)?(?:\n|$)", script[close.end():]) and after not in tuple(".([`*/%")
                # Joining with + is only the same where nothing binds tighter to the text.
                if not close or not (new_line or after in tuple(",;)}]+:")) \
                        or not (before[-1:] in tuple("(,=[:{+;}?") or re.search(r"\breturn$", before) or not before):
                    return None
                edits.append((i, end, f"{quote} + {value} + {quote}"))
            i = end
            continue
        char = script[i]
        if quote is None:
            if script[i:i + 2] in ("//", "/*"):
                quote, i = script[i:i + 2], i + 1
            elif char in "'\"`":
                quote, opened = char, i
        elif quote == "//":
            quote = None if char == "\n" else quote
        elif quote == "/*":
            if script.startswith("*/", i):
                quote, i = None, i + 1
        elif char == "\\":
            i += 1
        elif char == quote:
            quote = None
        i += 1
    return edits if len(edits) == len(spans) else None


def dry_run(script, env):
    """(marker ran, commands it ran) from a Bash that can do nothing, or None."""
    result = _restricted(script, env)
    return result and result[:2]


def dry_output(script, env):
    """What a script prints in a Bash that can do nothing."""
    result = _restricted(script, env)
    return result[2] if result else ""


def _restricted(script, env):
    """Run a script in a Bash that can do nothing.

    Restricted Bash refuses files, paths and output redirection. The only program it can find is
    the marker, plus tr, which only changes text; every other command is accepted and ignored. So no step is really carried out.
    """
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        (tmp / "bin").mkdir()
        (tmp / "work").mkdir()
        marker = tmp / "bin" / MARK
        marker.write_text(f'#!/bin/sh\n: > "{tmp}/hit"\n')
        marker.chmod(marker.stat().st_mode | stat.S_IXUSR)
        if tr := shutil.which("tr"):
            (tmp / "bin" / "tr").symlink_to(tr)
        (tmp / "script").write_text("enable -n kill\ncommand_not_found_handle() { return 0; }\nset -x\n" + script,
                                    encoding="utf-8")
        try:
            done = subprocess.run(["/bin/bash", "--noprofile", "--norc", "-r", str(tmp / "script")], cwd=tmp / "work",
                                  env={"PATH": str(tmp / "bin"), "PS4": "+ ", **env}, stdin=subprocess.DEVNULL,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10,
                                  start_new_session=True)
        except (OSError, ValueError, subprocess.TimeoutExpired):
            return None
        errors = done.stderr.decode("utf-8", "replace")
        ran = [line for line in errors.splitlines() if re.match(r"\++ ", line)]
        return (tmp / "hit").exists(), ran, done.stdout[:10 ** 6].decode("utf-8", "replace")
