#!/usr/bin/env python3
"""Stands in for `claude`, `gecko` and `gecko-mcp`, by the name it is called with. The folder that it is in holds
what it answers (`answers.json`), and it adds each call to `calls.jsonl` there."""
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).parent
ANSWERS = json.loads((HERE / "answers.json").read_text())
# The step that an answer's fields belong to.
STEPS = {"behaviours": "read", "quotes": "requote", "verdicts": "judge", "behaviours,draft,left_out": "shortlist",
         "hunts,procedures": "draft", "statements": "judge-drafts", "errors": "doubts"}


def note(**call) -> None:
    with open(HERE / "calls.jsonl", "a") as calls:
        calls.write(json.dumps(call) + "\n")


def claude(arguments):
    if arguments == ["--version"]:
        return print("9.9.9 (fake)")
    sys.stdin.read()
    schema = json.loads(arguments[arguments.index("--json-schema") + 1])
    step = STEPS[",".join(sorted(schema["properties"]))]
    files = {str(p): p.read_text(errors="replace") for p in Path(".").rglob("*") if p.is_file()}
    done = sum(json.loads(line).get("step") == step for line in open(HERE / "calls.jsonl")) \
        if (HERE / "calls.jsonl").exists() else 0
    note(step=step, arguments=arguments, files=files)
    answers = ANSWERS[step]
    answer = answers[min(done, len(answers) - 1)]
    if answer == "hang":
        child = subprocess.Popen(["sleep", "60"])
        note(hangs=[os.getpid(), child.pid])
        time.sleep(60)
    if answer == "fail":
        print("no: " + ANSWERS["secret"])
        sys.exit(3)
    print(json.dumps({"type": "system", "subtype": "init", "mcp_servers": [{"name": "gecko", "status": "connected"}]}))
    print(json.dumps({"is_error": False, "structured_output": answer, "total_cost_usd": 0.25, "num_turns": 1,
                      "permission_denials": [{"tool_input": ANSWERS["secret"]}]}))


def gecko(arguments):
    command = arguments[arguments.index("--json") + 1:]
    note(gecko=command)
    for path, error in ANSWERS["refusals"]:
        if error["code"] == "DATABASE_NOT_FOUND":
            print(json.dumps({"error": error}))
            sys.exit(1)
    if command[0] == "query":
        return print(json.dumps({"documents": [{"id": "T1003"}] if ANSWERS["techniques"] else []}))
    assert command[0] == "sync" and command[2] == "--check", command
    bundle = Path(command[1])
    held = {str(p.relative_to(bundle)): p.read_text() for p in sorted(bundle.rglob("*.md"))}
    for path, error in ANSWERS["refusals"]:
        if path == "*" or path in held:
            print(json.dumps({"error": error}))
            sys.exit(1)
    added = [{"id": path.removesuffix(".md"), "concept_type": "concept",
              "program": "\n".join(re.findall(r"^```javascript\n(.*?)^```", text, re.M | re.S)) or None}
             for path, text in held.items() if path not in ANSWERS["held"]]
    for concept in added:
        if concept["id"] in ANSWERS["programs"]:
            concept["program"] = ANSWERS["programs"][concept["id"]]
    updated = [c for c in added if c["id"] in ANSWERS["updated"]]
    print(json.dumps({"bundle_name": bundle.name, "warnings": ANSWERS["warnings"] if added else [],
                      "added": [c for c in added if c not in updated], "updated": updated}))


def gecko_mcp(_):
    if ANSWERS["tools"] is None:
        sys.exit("the config is wrong")
    for line in sys.stdin:
        message = json.loads(line)
        if "id" in message:
            result = {"tools": [{"name": name} for name in ANSWERS["tools"]]} if message["method"] == "tools/list" else {}
            print(json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": result}), flush=True)


{"claude": claude, "gecko": gecko, "gecko-mcp": gecko_mcp}[Path(sys.argv[0]).name](sys.argv[1:])
