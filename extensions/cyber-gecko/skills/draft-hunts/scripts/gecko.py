"""The person's GECKO: their settings, the bundle as GECKO reads it, the command, and its MCP server."""
import json
import os
import shutil
import subprocess
import tempfile
import threading
from pathlib import Path
from typing import NamedTuple

# The reads that the shortlist and the drafts may use. Whatever else the server offers is denied by name.
READS = ["cyber_procedures", "cyber_findings", "cyber_coverage_gaps", "cyber_blinded", "playbooks", "playbook"]
TECHNIQUE = "match $t isa attack-pattern, has attack-id $id; limit 1; fetch { \"id\": $id };"


class Broken(Exception):
    """GECKO did not answer, or refused what is not the drafts' fault. `detail` can hold the post's words."""

    def __init__(self, message: str, detail: str = ""):
        super().__init__(message)
        self.detail = detail


class Settings(NamedTuple):
    """What `start` was told, with each path absolute. An empty text is a setting that was not found."""
    source: str
    bundle: str
    database: str
    sensors: str
    gecko: str
    server: str
    config: str
    model: str


def find_server(gecko: str) -> str:
    """`gecko-mcp` beside the command, beside what the command links to, or on the PATH."""
    for folder in (Path(gecko).parent, Path(gecko).resolve().parent) if gecko else ():
        if os.access(folder / "gecko-mcp", os.X_OK):
            return str(folder / "gecko-mcp")
    return os.path.abspath(found) if (found := shutil.which("gecko-mcp")) else ""


def read_bundle(bundle: Path) -> dict[str, bytes]:
    """What GECKO's parser reads of a bundle, by path: no name that begins with a dot, and no link."""
    held = {}

    def walk(folder: Path, at: str) -> None:
        for entry in sorted(os.scandir(folder), key=lambda e: e.name):
            if entry.name.startswith(".") or entry.is_symlink():
                continue
            if entry.is_dir():
                walk(Path(entry.path), f"{at}{entry.name}/")
            elif entry.is_file() and (entry.name.endswith(".md") or at + entry.name == "bundle.json"):
                held[at + entry.name] = Path(entry.path).read_bytes()

    walk(bundle, "")
    return held


def write_bundle(held: dict[str, bytes], folder: Path) -> None:
    folder.mkdir(parents=True)
    for path, content in held.items():
        (folder / path).parent.mkdir(parents=True, exist_ok=True)
        (folder / path).write_bytes(content)


def folder_itself(bundle: str) -> str:
    """The bundle's folder under its own name, which is the one GECKO takes: no link, and the letter case it has."""
    path = Path(bundle).resolve()
    if path.is_dir():
        for name in os.listdir(path.parent):
            if name.casefold() == path.name.casefold() and (path.parent / name).samefile(path):
                return str(path.parent / name)
    return str(path)


def copy_of(settings: Settings, work: Path) -> Path:
    """Where a copy of the bundle goes: GECKO takes a bundle's name from its folder when `bundle.json` gives none."""
    return work / "copy" / Path(settings.bundle).name


def run(settings: Settings, *command: str) -> dict:
    """The JSON that one GECKO command prints, an error's included."""
    done = subprocess.run([settings.gecko, "--config", settings.config, "--database", settings.database, "--json",
                           *command], capture_output=True, text=True, timeout=300, stdin=subprocess.DEVNULL)
    try:
        reply = json.loads(done.stdout)
    except ValueError:
        reply = None
    if not isinstance(reply, dict):
        said = (done.stderr or done.stdout).strip()[-400:]
        raise Broken(f"`gecko {command[0]}` gave no answer (exit {done.returncode}): {said}")
    return reply


def check_sync(settings: Settings, bundle: Path) -> dict:
    return run(settings, "sync", str(bundle), "--check")


def server_command(settings: Settings) -> list[str]:
    return [settings.server, "--config", settings.config, "--database", settings.database]


def offered(command: list[str], timeout: float = 60) -> list[str]:
    """The names of the tools that an MCP server lists over stdio."""
    with tempfile.TemporaryFile("w+") as errors:
        server = subprocess.Popen(command, text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors)
        timer = threading.Timer(timeout, server.kill)
        timer.start()

        def send(**message) -> None:
            server.stdin.write(json.dumps({"jsonrpc": "2.0", **message}) + "\n")
            server.stdin.flush()

        def request(n: int, method: str, **params) -> dict:
            send(id=n, method=method, params=params)
            for line in server.stdout:
                reply = json.loads(line)
                if reply.get("id") == n:
                    return reply["result"]
            raise ValueError("no reply")

        try:
            request(1, "initialize", protocolVersion="2025-06-18", capabilities={},
                    clientInfo={"name": "draft-hunts", "version": "1"})
            send(method="notifications/initialized")
            names, n, more = [], 2, {}
            while True:
                page = request(n, "tools/list", **more)
                names += [tool["name"] for tool in page["tools"]]
                if not page.get("nextCursor"):
                    return names
                n, more = n + 1, {"cursor": page["nextCursor"]}
        except (OSError, ValueError, KeyError) as failed:
            server.kill()
            server.wait()
            errors.seek(0)
            said = errors.read().strip()[-400:]
            raise Broken(f"`gecko-mcp` did not list its tools: {said or failed}") from None
        finally:
            timer.cancel()
            server.kill()
            server.communicate()


def need_reads(settings: Settings, tools: list[str]) -> None:
    if absent := [name for name in READS if name not in tools]:
        raise Broken(f"`gecko-mcp` offers no {', '.join(absent)}: is \"cyber\" among [extensions] enabled in "
                     f"{settings.config}?")


def reads_only(settings: Settings, servers: Path) -> list[str]:
    """Writes the server's entry to `servers`; returns the arguments that let a model use its six reads alone."""
    tools = offered(server_command(settings))
    need_reads(settings, tools)
    command, *arguments = server_command(settings)
    servers.write_text(json.dumps({"mcpServers": {"gecko": {"command": command, "args": arguments}}}))

    def named(names) -> str:
        return ",".join(f"mcp__gecko__{name}" for name in names)

    return ["--mcp-config", str(servers), "--allowedTools", named(READS),
            "--disallowedTools", named(name for name in tools if name not in READS)]
