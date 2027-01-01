# AI-DevGuard

**A GitHub bot that breaks into your Flask app before someone else does, and then fixes the hole.**

It attacks a copy of your app on every pull request, shows the exact request that got in, asks an AI for a fix, and shows the fix **only after the same attacks fail against it**.

**[Try the live demo](https://leviken24.github.io/DEVGUARD/)**: break into a small shop yourself, then switch on the fix.

It also guards the pipeline itself: [Pipeline Guard](#pipeline-guard) finds and fixes holes in your GitHub Actions workflows.

It costs nothing to run: open-source scanners, GitHub Actions on a public repository, and a small open AI model (Qwen3.5-4B) that runs inside the Actions job itself. No API key, account, card or GPU is needed.

## Why it is different

Most scanners read code and guess. That gives long lists of "possible" problems, and most are false alarms. DevGuard tries each bug for real:

| [OWASP Benchmark for Python](https://github.com/OWASP-Benchmark/BenchmarkPython), 198 cases kept aside while building | Real bugs found | Safe code wrongly flagged |
|---|---|---|
| Scanners (Semgrep with DevGuard's rules, and Bandit) | 70 of 85 | 76 of 113 |
| **DevGuard's automatic attacks** | **80 of 85** | **0 of 113** |

These are the odd-numbered cases. Only the even-numbered ones were used while writing DevGuard. All cases come from the same generator, so they resemble each other, and the app needs no login. [`benchmarks/owasp.py`](benchmarks/owasp.py) reproduces the table, split by bug type, in under a minute.

### On real apps

DevGuard also ran on three well-known apps written by other people, with no settings at all: the [official Flask tutorial](https://github.com/pallets/flask/tree/main/examples/tutorial), [Flasky](https://github.com/miguelgrinberg/flasky) and [Microblog](https://github.com/miguelgrinberg/microblog).

| | Scanners | DevGuard's attacks |
|---|---|---|
| Warnings on the original apps | 6 | 0 |
| Found of 14 realistic bugs hidden in copies of them | 11 | 12 |

- Between them, the scanners and the attacks found all 14. The attacks missed one bug that needs the user's current password, and one that needs the user's own id.
- The first try reached almost nothing, because these apps need a database, an account and a login. DevGuard now sets those up by itself. It was improved with these three apps, and the bugs were written for this test, so expect lower numbers on an app it has never seen.
- 3 of the 6 scanner warnings are safe code. The other 3 are commands that only the developer can run.
- Pages that need a special role, such as an administrator, were not reached.

[`benchmarks/real_apps.py`](benchmarks/real_apps.py) lists the hidden bugs and repeats the test.

## Add it to your own Flask project

Create `.github/workflows/devguard.yml` in a public repository:

```yaml
name: DevGuard
on:
  pull_request:
    paths: ["**.py", ".github/workflows/**", "**/action.yml", "**/action.yaml"]
permissions: {}
jobs:
  review:
    uses: Leviken24/DEVGUARD/.github/workflows/review.yml@main
    permissions:
      contents: read
      pull-requests: write     # to comment
      security-events: write   # to fill the Security tab
```

That is all most projects need. DevGuard installs `requirements.txt`, looks for the Flask app (`app = Flask(...)` or `create_app()`), creates its database tables, signs up and logs in with a made-up account, and works out each route's inputs by itself. If it cannot start the app, it says so and falls back to scanners and the AI.

Optional settings go in `.devguard.toml`:

```toml
test_command = ["python", "-m", "pytest", "-q"]   # every fix must also pass these

[attack]
app = "shop.devguard:app"        # an app, or a function that returns one, if it needs test data
login = "shop.devguard:login"    # login(client) signs the test client in
```

`@main` always uses the newest version. To stay on one version, use a commit instead, and pass the same one as `with: version:`.

## How it works

```
pull request
  -> 1. Find.   Semgrep + Bandit read the code.
                Then a copy of the app is attacked: every changed route, six kinds of bug.
  -> 2. Fix.    The AI writes a fix for each bug. It judges only what no attack could reach.
  -> 3. Prove.  The same attacks run against the fixed copy.
                Harmless requests must get the same answer and run the same SQL as before,
                and the tests must pass.
  -> 4. Retry.  If a fix failed, the AI is told exactly what went wrong and tries once more.
  -> 5. Report. One comment and the Security tab. A person decides what to merge.
```

**An attack only counts when something really happens:**

| Bug | What DevGuard watches for |
|---|---|
| SQL injection (CWE-89) | Our text ends up outside the quotes of a real SQL statement |
| Command injection (CWE-78) | Our command creates a marker file |
| Code injection (CWE-94), unsafe deserialization (CWE-502) | Our Python code creates a marker folder |
| Path traversal (CWE-22) | The app opens a planted file outside its folder, or reveals that it exists |
| Cross-site scripting (CWE-79) | Our tag arrives in the page as a real HTML tag |

The AI never decides whether its own fix works, and it cannot hide a bug: without an attack to back it up, a finding it calls safe is still listed for review.

## Pipeline Guard

GitHub pastes `${{ ... }}` into a script **before** the shell starts. So in this step, a stranger can open a pull request titled `$(their-command)`, and their command runs with your secrets:

```yaml
on: pull_request_target
...
- run: echo "Thanks for ${{ github.event.pull_request.title }}"
```

Pipeline Guard works on every changed workflow or action file:

1. **Trace.** It follows text a stranger can write (titles, comments, branch names, commit messages, file names) through environment variables, step outputs, job outputs, a matrix, and your own actions and reusable workflows, up to the script that runs it.
2. **Rewrite.** It moves the text into an environment variable, with the right quotes for that spot in the script, and changes nothing else in the file.
3. **Prove.** It replays the script before and after with hostile text. The fix counts as proven only if the attack worked before, fails now, and harmless text still runs the same commands.

```diff
-        run: echo "Thanks for ${{ github.event.pull_request.title }}"
+        env:
+          PR_TITLE: ${{ github.event.pull_request.title }}
+        run: echo "Thanks for ${PR_TITLE}"
```

The replay needs no AI and carries nothing out:

| Language | How a fix is proven |
|---|---|
| Bash | Runs in Bash's restricted mode, where the only programs are a harmless marker and `tr` |
| JavaScript (`actions/github-script`) | Runs in Node with a fake GitHub client, and with no right to write files or start programs |
| Python, PowerShell | Not run. Their own parser says whether the hostile text became a command |

It looks for three kinds of hole:

| Hole | Fix |
|---|---|
| Text that becomes part of a script (CWE-94) | Rewritten and proven |
| Text with a line break that plants extra variables through `GITHUB_ENV` (CWE-77) | Rewritten and proven for one-line values. Blocks with a fixed end word, and `GITHUB_PATH`, need a manual fix |
| A stranger's code, or files from their build, that run next to your secrets (CWE-829) | Explained, needs a manual fix |

**Tested on [CodeQL's own test workflows](https://github.com/github/codeql/tree/main/actions/ql/test/query-tests/Security)**, with GitHub's expected results as the answer key. Half of the files were kept aside. The first try on those is the fair score, because after that the files had been looked at:

| Kind of hole | First try on unseen files | Not in the key | Same files now | Not in the key |
|---|---|---|---|---|
| Text that becomes a command | 87 of 101 | 19 | 86 of 101 | 2 |
| Text that plants variables | 14 of 29 | 3 | 20 of 29 | 1 |
| A stranger's code that runs | 11 of 18 | 6 | 15 of 18 | 2 |

- Some misses are on purpose. Pipeline Guard calls a step harmless when a condition lets in only people with write access, or when only a fixed branch name can arrive. CodeQL still lists those, often with a lower rating.
- The third row uses copies with every `actions/checkout` pinned to an old version. Since July 2026 current versions refuse a fork's code by themselves, and Pipeline Guard takes that into account.
- On 225 real workflows written by GitHub (its [starter workflows](https://github.com/actions/starter-workflows) and CodeQL's own), it reported nothing.

[`benchmarks/codeql_actions.py`](benchmarks/codeql_actions.py) repeats the test in seconds. To see it work, run `devguard pipeline --root demo_app/pipeline`.

**Limits:** It knows a handful of popular actions, so it misses text that comes out of others. It assumes that inputs typed in by hand (`workflow_dispatch`) come from people you trust, and that a label means someone you trust looked at the code. Without Node or PowerShell on the machine, those fixes are marked "partly checked".

## Results on the demo app

`demo_app` has 22 functions: 14 with a planted bug and 8 safe lookalikes. From an [Evaluate run on GitHub Actions](https://github.com/Leviken24/DEVGUARD/actions/runs/52787199343) with no GPU:

| Stage | Bugs found | False alarms |
|---|---|---|
| Scanners only | 14 of 14 | 8 |
| Automatic attacks alone | 14 of 14 | 0 |
| What the bot reports in the end | 14 of 14 | 0 |

- **The attacks also found 2 bugs nobody planted:** path traversal in `count_lines`, and cross-site scripting in `greet`, which was written as a safe example of something else.
- **Fixes are the weak spot.** Of those 16 bugs, 10 got a proven fix. The other 6 fixes were rejected, because the attack still worked or normal behaviour changed. Rejected fixes are never shown.
- **On 24 other small bugs**, written for this and kept aside until the end, the AI got 15 usable fixes that kept the feature working. Two more fixes were shown but changed the feature: one allowed too few column names, and one ignored the input. The second kind is now refused.
- The AI's answers vary between runs, so expect these fix counts to move a little.

This app was written for this project, so these numbers show how the pipeline behaves, not how it does on other code.

## Security design

- **Separate jobs.** The jobs that run the AI never run the repository's code. The jobs that run the code have no secrets and no write access. The job that comments treats everything as plain text.
- **The bot comes from the base branch or this repository**, so a pull request cannot change its own reviewer.
- **Attacks run on a copy**, inside the job, with a test client. Nothing listens on the network, and a SQLite database outside the repository is copied first. Payloads only create an empty marker or name a planted file.
- **A fix can only replace the body of one function** and add imports. Changes to its name, arguments or decorators are refused.
- **`# nosec` and `# nosemgrep` are ignored**, so a pull request cannot hide its own bug.
- **Nothing is merged or edited automatically.**

## Known limits

- **Flask only.** Other Python code still gets the scanners and the AI, without attacks.
- **"Proven" means proven against DevGuard's attacks.** That is strong evidence, not a guarantee. Likewise, code that resists every attack can still have a bug, so those findings stay listed under "Probably harmless".
- **Attacks can only test what they can reach.** Unusual logins, special roles and data that no form creates may need the two `[attack]` settings above. DevGuard says when it could not reach the flagged line.
- **It does not look for** missing permission checks, bugs that need several requests, or stored cross-site scripting.
- The code under test could fake a passing result on purpose. Review fixes as you would any other code.
- Attack requests are real requests to a copy of your app. Python code in the app cannot reach other machines during attacks, but programs it starts can, so do not give this workflow any keys.
- The AI is small. Expect missed fixes, and read the ones it gives you. A wrong fix can get through, for example one whose list of allowed names is too short.
- The first run downloads about 2.7 GB. Later runs normally use GitHub's cache. If nothing is found, the AI is not started at all.

## Run it locally (optional, Linux or macOS)

```bash
pip install -e '.[dev]'
python -m pytest                              # the AI is replaced by a local stand-in
devguard find demo_app/app.py                 # scan and attack, no AI needed
devguard pipeline                             # check your workflows, no AI, carries no step out
bash scripts/start_model.sh                   # Linux x64 only: downloads and starts the AI (2.7 GB)
devguard run demo_app/app.py                  # everything
```

`find`, `verify` and `run` execute the repository's own code, so only use them on code you trust.

To use any other OpenAI-compatible service instead, set `DEVGUARD_BASE_URL`, `DEVGUARD_MODEL` and `DEVGUARD_API_KEY`. For models that think before answering, also raise `DEVGUARD_MAX_TOKENS`.

## Background

Inspired by the concept in Saleem, Laeeq and Abbasi, *AI-DevGuard: An Artificial Intelligence Framework for Automating and Securing the Software Development Life Cycle* (2026), https://doi.org/10.5281/zenodo.19452079. The paper proposes a framework and does not include an implementation. This is an independent, much narrower build. The automatic attacks and the proof step are this project's own addition.
