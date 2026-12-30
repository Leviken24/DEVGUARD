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
  -> 4. If the fix failed, the AI is told which check failed and tries once more
  -> 5. One comment on the pull request. A person decides what to merge.
```

The AI never decides whether its own fix works. If it calls something a false alarm but the attack succeeds, the bot overrules it.

It covers SQL injection (CWE-89), command injection (CWE-78), path traversal (CWE-22), cross-site scripting (CWE-79), code injection (CWE-94) and unsafe deserialization (CWE-502) in Flask-style code.

## Try it on GitHub

1. Put this code in a **public** repository.
2. Open **Actions**, choose **Evaluate**, and press **Run workflow**. The results table appears on the run's page.
3. To see the bot comment, edit any line of `demo_app/app.py` on a new branch and open a pull request.

## Results

`demo_app` has 15 functions: 10 with a planted bug and 5 safe lookalikes. The answer key is checked against real attacks in the test suite.

From an [Evaluate run on GitHub Actions](https://github.com/Leviken24/DEVGUARD/actions/runs/52752866725) (Qwen3.5-4B, no GPU, about 8 minutes in total):

| Stage | Bugs found | False alarms | Precision | Recall |
|---|---|---|---|---|
| Scanners only | 10 of 10 | 5 | 67% | 100% |
| Scanners + AI triage | 8 of 10 | 1 | 89% | 80% |
| Scanners + AI triage + attack tests | 10 of 10 | 1 | 91% | 100% |

**The AI wrongly called 2 real bugs safe.** The attack tests showed that both could be exploited, so the bot reported them anyway. Without an attack test for those functions, they would have been listed as "probably harmless".

Results vary between runs, even with the same model and code:

| Run | Real bugs the AI called safe | Fixes proposed | Proven | Rejected |
|---|---|---|---|---|
| GitHub, Evaluate (above) | 2 | 9 | 5 | 4 |
| GitHub, [demo pull request](https://github.com/Leviken24/DEVGUARD/pull/1) | 2 | 9 | 6 | 3 |
| Separate 4-core machine | 0 | 11 | 7 | 4 |

All three runs ended with 10 of 10 bugs reported and 1 false alarm. Every fix that left the attack working or broke the existing tests was rejected, not shown as proven. A scanner warning alone does not reject a fix, so a proven fix can still be flagged (for example `download`).

These functions were written for this project, along with the rules that find them. The numbers show how the pipeline behaves; they do not predict accuracy on other code.

## Security design

- **Separate jobs.** The jobs that run the AI never run the pull request's code. The jobs that run the code have no secrets. The job that comments treats everything as plain text.
- **The bot runs from the base branch**, so a pull request cannot change its own reviewer.
- **A fix can only replace the body of one function** and add imports. Changes to its name, arguments or decorators are refused.
- **`# nosec` and `# nosemgrep` are ignored**, so a pull request cannot hide its own bug.
- **Nothing is merged or edited automatically.**

## Known limits

- A fix is called "proven" only against the attacks in the test suite. That is strong evidence, not a guarantee.
- Without an attack test for a function, a fix is labelled "partly checked".
- The verify job runs the pull request's code, so a malicious author could fake a passing result. Review fixes as you would any other code.
- The AI is small, so expect missed fixes, wrong reasons and real bugs called safe. Only an attack test can overrule it. A finding it calls safe is still listed for review unless an attack test agrees. If it fails to start or answer, the run stops or falls back to scanner findings.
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
