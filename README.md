# AI-DevGuard

A GitHub bot that finds security bugs in Python pull requests, asks an AI for a fix, and shows the fix **only after it passes automatic checks**.

It costs nothing to run: open-source scanners, GitHub Actions on a public repository, and a small open AI model (Qwen3.5-4B) that runs inside the Actions job itself. No API key, account, card or GPU is needed.

## How it works

```
pull request
  -> 1. Semgrep + Bandit find suspicious code
  -> 2. AI decides: real bug or false alarm?  Then it writes a fix
  -> 3. Ordinary code tests the fix:
         did the attack work before?   is it blocked now?
         do the normal tests pass?     are the scanners happy?
  -> 4. One comment on the pull request. A person decides what to merge.
```

The AI never decides whether its own fix works. If it calls something a false alarm but the attack succeeds, the bot overrules it.

It covers SQL injection (CWE-89), command injection (CWE-78) and path traversal (CWE-22) in Flask-style code.

## Try it on GitHub

1. Put this code in a **public** repository.
2. Open **Actions**, choose **Evaluate**, and press **Run workflow**. The results table appears on the run's page.
3. To see the bot comment, edit any line of `demo_app/app.py` on a new branch and open a pull request.

## Results

`demo_app` has 15 functions: 10 with a planted bug and 5 safe lookalikes. The answer key is checked against real attacks in the test suite.

| Stage | Bugs found | False alarms | Precision | Recall |
|---|---|---|---|---|
| Scanners only | 10 of 10 | 5 | 67% | 100% |
| Scanners + AI triage (Qwen3.5-4B) | 10 of 10 | 1 | 91% | 100% |

The AI proposed 11 fixes. The checks proved 7 and rejected 4, so no failing fix would have been shown as working. This was one run on a 4-core machine without a GPU, and the AI step took about 4 minutes. The larger Qwen3.5-9B proved 8 fixes but left 2 false alarms and took 10 minutes, so the smaller model is the default.

These functions were written for this project, along with the rules that find them. The numbers show how the pipeline behaves; they do not predict accuracy on other code.

## Security design

- **Three separate jobs.** The job that runs the AI never runs the pull request's code. The job that runs the code has no secrets. The job that comments treats everything as plain text.
- **The bot runs from the base branch**, so a pull request cannot change its own reviewer.
- **A fix can only replace the body of one function** and add imports. Changes to its name, arguments or decorators are refused.
- **`# nosec` and `# nosemgrep` are ignored**, so a pull request cannot hide its own bug.
- **Nothing is merged or edited automatically.**

## Known limits

- A fix is called "proven" only against the attacks in the test suite. That is strong evidence, not a guarantee.
- Without an attack test for a function, a fix is labelled "partly checked".
- The verify job runs the pull request's code, so a malicious author could fake a passing result. Review fixes as you would any other code.
- The AI is small, so expect some missed fixes and wrong reasons. If it fails to start or answer, the run stops or falls back to scanner findings.
- The first run downloads about 2.7 GB. Later runs normally use GitHub's cache.
- Your code stays on the machine running the job, unless you choose a hosted AI service.

## Run it locally (optional, Linux or macOS)

```bash
pip install -e '.[dev]'
python -m pytest                       # the AI is replaced by a local stand-in
devguard scan demo_app/app.py          # no AI needed
bash scripts/start_model.sh            # Linux x64 only: downloads and starts the AI (2.7 GB)
devguard run demo_app/app.py           # full pipeline
```

`run` and `verify` execute the repository's own code, so only use them on code you trust.

To use any other OpenAI-compatible service instead, set `DEVGUARD_BASE_URL`, `DEVGUARD_MODEL` and `DEVGUARD_API_KEY`. For models that think before answering, also raise `DEVGUARD_MAX_TOKENS`.

## Use it on your own project

Set the test command in `.devguard.toml`. For "proven" fixes, add one attack test per risky function, as in `demo_app/exploits`.

## Background

Inspired by the concept in Saleem, Laeeq and Abbasi, *AI-DevGuard: An Artificial Intelligence Framework for Automating and Securing the Software Development Life Cycle* (2026), https://doi.org/10.5281/zenodo.19452079. The paper proposes a framework and does not include an implementation. This is an independent, much narrower build, and the verification step is this project's own addition.
