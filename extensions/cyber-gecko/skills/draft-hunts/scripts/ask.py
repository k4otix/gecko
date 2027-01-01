"""Runs one locked model process: it reads one folder and answers in JSON."""
import json
import os
import signal
import subprocess
import time
from pathlib import Path

# The model that this was tried with.
MODEL = "claude-opus-5-6"


def locked(model: str) -> list[str]:
    """A process that can read its folder, and do nothing else."""
    return ["claude", "-p", "--restricted", "--tools", "Read", "--strict-mcp-config", "--no-session-persistence",
            "--output-format", "stream-json", "--verbose", "--model", model]


CLAUDE = locked(MODEL)
# What each answer took: `seconds`, `usd` at list prices, `turns`, and how many calls were `denied`.
SPENT: list[dict] = []
# Without the person's own instructions for their projects.
ENVIRONMENT = {**os.environ, "CLAUDE_CODE_DISABLE_CLAUDE_MDS": "1", "CLAUDE_CODE_DISABLE_AUTO_MEMORY": "1"}
TYPES = {"object": dict, "array": list, "string": str, "integer": int, "null": type(None)}


class Failed(Exception):
    """The step gave no result that can be used. What it says can hold the post's words."""


def misfit(value, schema: dict, at: str = "answer") -> str | None:
    """What in the value is not as the schema says. Knows only the keywords that steps.py uses."""
    types = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
    if not any(isinstance(value, TYPES[t]) for t in types) or isinstance(value, bool):
        return f"{at} is not {' or '.join(types)}"
    if "enum" in schema and value not in schema["enum"]:
        return f"{at} is {value!r}"
    if isinstance(value, dict):
        if value.keys() != schema["properties"].keys():
            return f"{at} has the keys {sorted(value)}"
        inner = ((value[k], s, f"{at}.{k}") for k, s in schema["properties"].items())
    elif isinstance(value, list):
        if len(value) > schema.get("maxItems", len(value)):
            return f"{at} has {len(value)} items"
        inner = ((v, schema["items"], f"{at}[{n}]") for n, v in enumerate(value))
    else:
        return None
    return next((wrong for v, s, a in inner if (wrong := misfit(v, s, a))), None)


def _run(command: list[str], folder: Path, prompt: str, timeout: int) -> str:
    # Its own process group, so that what it started stops with it.
    process = subprocess.Popen(command, cwd=folder, env=ENVIRONMENT, text=True, start_new_session=True,
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        out, err = process.communicate(prompt, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise Failed(f"timeout after {timeout} s") from None
    finally:
        # Also when the person stops the run: a model that goes on costs money that nobody sees.
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.communicate()
    if process.returncode:
        raise Failed(f"exit {process.returncode}: {(err or out)[-500:]}")
    return out


def ask(folder: Path, prompt: str, schema: dict, command: list[str] = CLAUDE, timeout: int = 600) -> dict:
    started = time.monotonic()
    out = _run([*command, "--json-schema", json.dumps(schema)], folder, prompt, timeout)
    try:
        messages = [json.loads(line) for line in out.splitlines()]
        reply = messages[-1]
    except (ValueError, IndexError):
        raise Failed(f"not JSON: {out[:200]}") from None
    if "--mcp-config" in command:
        servers = [s for m in messages if m.get("subtype") == "init" for s in m["mcp_servers"]]
        if not servers or any(s["status"] != "connected" for s in servers):
            raise Failed(f"GECKO's MCP server did not start: {servers}")
    if not isinstance(reply, dict) or reply.get("is_error") is not False:
        raise Failed(f"error: {out[:500]}")
    answer = reply.get("structured_output")
    if wrong := misfit(answer, schema):
        raise Failed(f"shape: {wrong}")
    SPENT.append({"seconds": round(time.monotonic() - started), "turns": reply.get("num_turns"),
                  "usd": reply.get("total_cost_usd") or 0, "denied": len(reply.get("permission_denials") or [])})
    return answer
