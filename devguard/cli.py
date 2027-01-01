"""Command line entry point."""
import argparse
import json
import sys
from pathlib import Path

from . import report
from .find import find
from .llm import DEFAULT_MODEL, LLM
from .propose import propose, retry
from .scan import ScanError, python_files, scan
from .verify import verify


def _read(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _write(path, text):
    if path == "-":
        print(text)
        return
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(text + "\n", encoding="utf-8")


def _wanted(args):
    if args.files_from:
        return [f for f in Path(args.files_from).read_text(encoding="utf-8").split("\0") if f]
    return args.files or None


def _files(args):
    return python_files(args.root, _wanted(args))


def _all_items(args):
    extra = _read(args.pipeline)["items"] if args.pipeline and Path(args.pipeline).is_file() else []
    return _read(args.input)["items"] + extra


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(prog="devguard", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)

    def command(name, text, takes_input=False, takes_files=False):
        sub = commands.add_parser(name, help=text)
        sub.add_argument("--root", default=".", help="repository to check")
        sub.add_argument("--out", default="-", help="output file, or - for the screen")
        if takes_input:
            sub.add_argument("--in", dest="input", required=True, help="JSON from the previous step")
        if takes_files:
            sub.add_argument("files", nargs="*", help="files to check (default: all)")
            sub.add_argument("--files-from", help="file listing paths, separated by NUL characters")
        return sub

    command("scan", "list scanner findings", takes_files=True)
    command("find", "scan, then attack the running app (runs the repo's own code)", takes_files=True)
    command("propose", "ask the AI for verdicts and fixes", takes_input=True)
    command("verify", "test every proposed fix (runs the repo's own code)", takes_input=True)
    command("retry", "ask the AI again about fixes that failed", takes_input=True)
    command("pipeline", "find and fix holes in GitHub Actions workflows (no AI, carries no step out)", takes_files=True).add_argument(
        "--json", action="store_true", help="write JSON for the report and sarif commands")
    for name, text in (("report", "write the pull request comment"), ("sarif", "write the results for GitHub's Security tab")):
        command(name, text, takes_input=True).add_argument("--pipeline", help="JSON from the pipeline command, to add to the results")
    command("evaluate", "score results against an answer key", takes_input=True).add_argument(
        "--truth", required=True)
    command("run", "do everything locally (runs the repo's own code)", takes_files=True)
    args = parser.parse_args(argv)

    try:
        if args.command == "scan":
            _write(args.out, json.dumps([f.to_dict() for f in scan(args.root, _files(args))], indent=2))
        elif args.command == "find":
            _write(args.out, json.dumps({"items": find(args.root, _files(args))}, indent=2))
        elif args.command == "propose":
            llm = LLM()
            items = propose(args.root, _read(args.input)["items"], llm)
            _write(args.out, json.dumps({"model": llm.model, "items": items}, indent=2))
        elif args.command == "verify":
            data = _read(args.input)
            data["items"] = verify(args.root, data["items"])
            _write(args.out, json.dumps(data, indent=2))
        elif args.command == "retry":
            data = _read(args.input)
            data["items"] = retry(args.root, data["items"], LLM())
            _write(args.out, json.dumps(data, indent=2))
        elif args.command == "pipeline":
            from .pipeline import pipeline  # the job that writes the comment runs without extra packages
            items = pipeline(args.root, _wanted(args))
            _write(args.out, json.dumps({"items": items}, indent=2) if args.json else report.comment(items))
        elif args.command == "report":
            _write(args.out, report.comment(_all_items(args)))
        elif args.command == "sarif":
            _write(args.out, json.dumps(report.sarif(_all_items(args)), indent=2))
        elif args.command == "evaluate":
            data = _read(args.input)
            _write(args.out, report.evaluation(data["items"], _read(args.truth),
                                               data.get("model", DEFAULT_MODEL)))
        else:
            llm = LLM()
            items = verify(args.root, propose(args.root, find(args.root, _files(args)), llm))
            _write(args.out, report.comment(verify(args.root, retry(args.root, items, llm))))
    except ScanError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
