import shutil
from pathlib import Path

import pytest
import yaml

from devguard.expressions import references, source_of
from devguard.pipeline import pipeline
from devguard.replay import _node, replay
from devguard.report import comment, sarif
from devguard.shell import MARK, bash_places, dry_run

DEMO = Path(__file__).parent.parent / "demo_app" / "pipeline"


def check(tmp_path, steps, on="pull_request_target", job="", name="w.yml"):
    folder = tmp_path / ".github" / "workflows"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / name).write_text(f"on: {on}\njobs:\n  a:\n    runs-on: ubuntu-latest\n{job}    steps:\n{steps}", encoding="utf-8")
    return pipeline(tmp_path)


def fixed(tmp_path, item):
    """The file after the suggested diff, as data."""
    lines = (tmp_path / item["path"]).read_text(encoding="utf-8").splitlines()
    out, at = [], 0
    for line in item["fix"]["diff"].splitlines()[2:]:
        if line.startswith("@@"):
            start = int(line.split()[1].split(",")[0][1:]) - 1
            out += lines[at:start]
            at = start
        elif line.startswith("+"):
            out.append(line[1:])
        else:
            at += 1
            out += [line[1:]] if line.startswith(" ") else []
    return yaml.load("\n".join(out + lines[at:]), yaml.BaseLoader)["jobs"]["a"]["steps"]


@pytest.mark.parametrize("run, result", [
    ('echo "Hi ${{ github.event.pull_request.title }}!"', 'echo "Hi ${PR_TITLE}!"'),
    ("echo Hi ${{ github.event.pull_request.title }}", 'echo Hi "$PR_TITLE"'),
    ("echo 'Hi ${{ github.event.pull_request.title }}!'", "echo 'Hi '\"$PR_TITLE\"'!'"),
    ("echo '${{ github.event.pull_request.title }}'", 'echo "$PR_TITLE"'),
    ('x=$(echo "${{ github.event.pull_request.title }}")', 'x=$(echo "${PR_TITLE}")'),
    ("cat <<END\n${{ github.event.pull_request.title }}\nEND", "cat <<END\n${PR_TITLE}\nEND"),
    ("for f in ${{ github.event.pull_request.title }}; do echo $f; done", "for f in $PR_TITLE; do echo $f; done"),
])
def test_rewrites_for_the_place_in_the_script(tmp_path, run, result):
    block = "      - name: x\n        run: |\n" + "".join(f"          {line}\n" for line in run.split("\n"))
    item, = check(tmp_path, block)
    assert item["status"] == "proven", item
    step, = fixed(tmp_path, item)
    assert step["run"].rstrip("\n") == result
    assert step["env"] == {"PR_TITLE": "${{ github.event.pull_request.title }}"}


@pytest.mark.parametrize("steps", [
    "      - run: ${{ github.head_ref }} --version\n",
    '      - run: "echo ${{ github.head_ref }}"\n',
    "      - run: echo ${{ github.head_ref }} # note\n        env: {A: b}\n",
    "      - env:\n          HEAD_REF: taken\n        run: echo ${{ github.head_ref }}\n",
    "      - run: >\n          echo\n          ${{ github.head_ref }}\n",
])
def test_every_yaml_layout_is_fixed_exactly_or_not_at_all(tmp_path, steps):
    item, = check(tmp_path, steps)
    if item["status"] == "proven":
        step, = fixed(tmp_path, item)
        assert "${{" not in step["run"] and "${{ github.head_ref }}" in step["env"].values()
        assert step["env"].get("HEAD_REF") in ("taken", "${{ github.head_ref }}")
    else:
        assert item["status"] in ("no_fix", "rejected") and item["note"]


@pytest.mark.parametrize("steps", [
    "      - run: echo ${{ github.event.pull_request.number }} ${{ github.sha }}\n",
    "      - run: echo ${{ contains(github.event.pull_request.title, 'x') }} ${{ github.head_ref == 'main' }}\n",
    "      - run: echo ${{ github.head_ref && 'yes' || 'no' }}\n",
    "      - run: echo \"$T\"\n        env:\n          T: ${{ github.event.pull_request.title }}\n",
    "      - run: bash -c 'echo \"$T\"'\n        env:\n          T: ${{ github.event.pull_request.title }}\n",
    "      - run: echo ${{ github.event.issue.title }}\n",  # always empty for this event
    "      - id: a\n        run: echo \"n=$(echo \"$T\" | tr -cd a-z)\" >> $GITHUB_OUTPUT\n        env:\n          T: ${{ github.head_ref }}\n"
    "      - run: echo ${{ steps.a.outputs.n }}\n",
    "      - uses: actions/github-script@v8\n        with:\n          script: |\n            const e = ${{ toJSON(github.event) }};\n",
])
def test_safe_steps_are_left_alone(tmp_path, steps):
    assert check(tmp_path, steps) == []


def test_follows_text_through_outputs_environment_and_jobs():
    items = {i["function"]: i for i in pipeline(DEMO)}
    assert {n: i["status"] for n, i in items.items()} == {
        "greet / Greet": "proven", "label / Log the topic": "proven", "Print": "proven", "label / Answer": "proven",
        "label / Run the command in the comment": "no_fix", "test / Get the pull request": "no_fix"}
    assert items["label / Log the topic"]["trace"] == [
        "github.event.pull_request.title", "env TITLE", "steps.topic.outputs.name", "needs.greet.outputs.topic", "Bash script"]
    assert "triage.yml passes it as input branch" in items["Print"]["trace"][1]


def test_changing_only_the_caller_still_reports_the_action_it_reaches():
    assert "Print" in {i["function"] for i in pipeline(DEMO, [".github/workflows/triage.yml"])}
    assert pipeline(DEMO, ["README.md"]) == []


def test_says_who_can_use_it(tmp_path):
    step = "      - run: echo ${{ github.head_ref }}\n"
    assert check(tmp_path, step)[0]["severity"] == "9.3"
    assert check(tmp_path, step, on="pull_request")[0]["severity"] == "5.0"


def test_a_condition_that_keeps_strangers_out_makes_it_harmless(tmp_path):
    guard = "    if: github.event.pull_request.head.repo.full_name == github.repository{}\n"
    step = "      - run: echo ${{ github.head_ref }}\n"
    assert check(tmp_path, step, job=guard.format(""))[0]["status"] == "dismissed"
    assert check(tmp_path, step, job=guard.format(" || true"))[0]["status"] == "proven"
    # This event has no pull_request, so the condition means nothing.
    other = "    if: github.event.pull_request.author_association == 'MEMBER'\n"
    assert check(tmp_path, "      - run: echo ${{ github.event.issue.title }}\n", on="issues", job=other)[0]["status"] == "proven"


@pytest.mark.parametrize("on, uses, reported", [
    ("pull_request_target", "actions/checkout@v4", False),  # refuses by itself since July 2026
    ("pull_request_target", "actions/checkout@v4.2.0", True),
    ("pull_request_target", "actions/checkout@" + "a" * 40, True),
    ("pull_request_target", "actions/checkout@" + "a" * 40 + " # v4.4.0", False),
    ("issue_comment", "actions/checkout@v7", True),
    ("pull_request", "actions/checkout@v1", False),
])
def test_running_a_strangers_code(tmp_path, on, uses, reported):
    steps = f"      - uses: {uses}\n        with:\n          ref: refs/pull/1/merge\n      - run: npm test\n"
    assert [i["category"] for i in check(tmp_path, steps, on=on)] == ["unsafe-checkout"] * reported


def test_the_dry_run_carries_nothing_out(tmp_path):
    target = tmp_path / "made"
    hit, ran = dry_run(f"touch {target}\n/bin/touch {target}\necho x > {target}\n{MARK}", {})
    assert hit and any("touch" in line for line in ran) and not target.exists()


def test_places_in_bash():
    script = "echo X \"X $(f X) 'X'\" 'X' # X\ncat <<'E'\nX\nE\n"
    spans = [(i, i + 1) for i, c in enumerate(script) if c == "X"]
    assert [p for p, _ in bash_places(script, spans)] == ["bare", "double", "bare", "double", "single", "comment", "other"]


def test_expressions():
    assert references("format('{0}', github.head_ref)") == {("github.head_ref", False)}
    assert references("fromJSON(toJSON(github.event['issue'])).title") == {("github.event.issue", True)}
    assert references("a == b || github.ref") == {("github.ref", False)}
    assert source_of("github.event", True, {"issues"}) and not source_of("github.event", False, {"issues"})


@pytest.mark.parametrize("text", ["", "- a", "on: push\njobs: [", "on: push\njobs:\n  a: null\n  b: {steps: 3}\n",
                                  "on: push\njobs: &a\n  b: *a\n",
                                  "a: &a [x, x]\n" + "".join(f"{b}: &{b} [" + ", ".join([f"*{a}"] * 20) + "]\n" for a, b in zip("abcdefgh", "bcdefghi"))])
def test_odd_files_do_not_stop_it(tmp_path, text):
    folder = tmp_path / ".github" / "workflows"
    folder.mkdir(parents=True)
    (folder / "w.yml").write_text(text, encoding="utf-8")
    assert pipeline(tmp_path) == []


def test_report_and_security_tab():
    items = pipeline(DEMO)
    text = comment(items)
    assert "**6 to review, 4 with a proven fix" in text and "Who can use it" in text and "GREET\\_TOPIC" not in text
    results = sarif(items)["runs"][0]
    assert len(results["results"]) == 6 and {r["id"] for r in results["tool"]["driver"]["rules"]} == {"workflow-injection", "unsafe-checkout"}


def script_step(language, script):
    body = "".join(f"            {line}\n" for line in script.split("\n"))
    if language == "javascript":
        return "      - uses: actions/github-script@v8\n        with:\n          script: |\n" + body
    return f"      - shell: {language}\n        run: |\n" + body


TITLE = "${{ github.event.pull_request.title }}"


@pytest.mark.parametrize("language, script, result", [
    ("javascript", f"const t = '{TITLE}';\ncore.info(t);", "const t = process.env.PR_TITLE;\ncore.info(t);"),
    ("javascript", f"return \"Hi {TITLE}!\"", 'return "Hi " + process.env.PR_TITLE + "!"'),
    ("javascript", f"core.info(`Hi {TITLE}`)", "core.info(`Hi ${process.env.PR_TITLE}`)"),
    ("python", f"print('{TITLE}')", "import os\nprint(os.environ[\"PR_TITLE\"])"),
    ("python", f"import os\nprint('Hi {TITLE}!')", "import os\nprint(('Hi ' + os.environ[\"PR_TITLE\"] + '!'))"),
    ("python", f'import os\nprint(f"Hi {TITLE}")', "import os\nprint(f\"Hi {os.environ['PR_TITLE']}\")"),
    ("pwsh", f'Write-Host "Hi {TITLE}"', 'Write-Host "Hi ${env:PR_TITLE}"'),
    ("pwsh", f"Write-Host 'Hi {TITLE}!'", "Write-Host ('Hi ' + $env:PR_TITLE + '!')"),
    ("pwsh", f"$t = @'\nHi\n'@\nWrite-Host {TITLE}", "$t = @'\nHi\n'@\nWrite-Host $env:PR_TITLE"),
])
def test_proves_fixes_in_other_languages(tmp_path, language, script, result):
    if language == "pwsh" and not shutil.which("pwsh") or language == "javascript" and not _node():
        pytest.skip(f"{language} is not installed")
    item, = check(tmp_path, script_step(language, script))
    assert item["status"] == "proven", item
    step, = fixed(tmp_path, item)
    assert (step.get("run") or step["with"]["script"]).rstrip("\n") == result


@pytest.mark.parametrize("language, script", [
    ("python", f"import os\nos.system('echo {TITLE}')"),
    ("javascript", f"require('child_process').execSync('echo {TITLE}')"),
    ("javascript", f"eval('f({TITLE})')"),
    ("pwsh", f'Invoke-Expression "echo {TITLE}"'),
])
def test_never_proves_a_fix_that_still_runs_the_text(tmp_path, language, script):
    item, = check(tmp_path, script_step(language, script))
    assert item["status"] in ("rejected", "no_fix"), item


@pytest.mark.skipif(not _node(), reason="Node is not installed")
def test_the_javascript_replay_cannot_write_files_or_start_programs(tmp_path):
    escape = "const p = this.constructor.constructor('return process')(); const r = p.getBuiltinModule;"
    target = tmp_path / "made"
    replay("javascript", [(escape + f"r('fs').writeFileSync('{target}', 'x')", {}),
                          (escape + f"r('child_process').execSync('touch {target}')", {})])
    assert not target.exists()


@pytest.mark.parametrize("run, result", [
    ('echo "T=$T" >> "$GITHUB_ENV"', "echo \"T=${T//[$'\\r\\n']/ }\" >> \"$GITHUB_ENV\""),
    ('echo "T=$(gh pr view 1 --json body --jq .body)" >> $GITHUB_ENV',
     "echo \"T=$(gh pr view 1 --json body --jq .body | tr -d '\\r\\n')\" >> $GITHUB_ENV"),
])
def test_text_cannot_plant_other_variables(tmp_path, run, result):
    steps = f"      - env:\n          T: ${{{{ github.event.pull_request.body }}}}\n        run: |\n          {run}\n"
    item, = check(tmp_path, steps)
    assert (item["category"], item["status"]) == ("environment-injection", "proven"), item
    step, = fixed(tmp_path, item)
    assert step["run"].rstrip("\n") == result


@pytest.mark.parametrize("run", [
    "echo \"T=$(echo \"$T\" | tr -d '\\n')\" >> $GITHUB_ENV",
    "echo T=$T >> $GITHUB_ENV",  # without quotes the shell already joins the lines
    'echo "N=1" >> $GITHUB_ENV',
])
def test_harmless_writes_to_the_environment(tmp_path, run):
    steps = f"      - env:\n          T: ${{{{ github.event.pull_request.body }}}}\n        run: |\n          {run}\n"
    assert check(tmp_path, steps) == []


def test_a_fixed_end_word_is_reported_for_a_manual_fix(tmp_path):
    steps = ("      - env:\n          T: ${{ github.event.comment.body }}\n        run: |\n          {\n            echo 'T<<EOF'\n"
             "            echo \"$T\"\n            echo EOF\n          } >> \"$GITHUB_ENV\"\n")
    item, = check(tmp_path, steps, on="issue_comment")
    assert item["category"] == "environment-injection" and item["checks"] == {"attack_worked_before": True} and item["status"] == "no_fix"


@pytest.mark.parametrize("path, reported", [("", True), ("        path: ${{ runner.temp }}/build\n", False)])
def test_running_code_next_to_a_strangers_build(tmp_path, path, reported):
    steps = ("      - uses: actions/download-artifact@v8\n        with:\n          run-id: ${{ github.event.workflow_run.id }}\n"
             + ("  " + path if path else "") + "      - run: npm test\n")
    assert [i["category"] for i in check(tmp_path, steps, on="workflow_run")] == ["poisoned-artifact"] * reported
