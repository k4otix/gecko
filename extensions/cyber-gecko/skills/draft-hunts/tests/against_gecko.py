"""What the scripts make of a real GECKO, for the Rust tests `draft_hunts_skill_test.rs`.

  against_gecko.py check  the answer of `finish.check` to each set of drafts
  against_gecko.py tools  the arguments that a model with GECKO's reads gets

The settings and the sets are JSON on stdin; the answer is JSON on stdout."""
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import finish
import gecko
import steps


def check(settings: gecko.Settings, drafts: list[dict], instead: dict[str, str]) -> dict:
    """`instead` are files put over the written ones, past what `finish.write` refuses."""
    with tempfile.TemporaryDirectory() as folder:
        work = Path(folder)
        copy = gecko.copy_of(settings, work)
        gecko.write_bundle(gecko.read_bundle(Path(settings.bundle)), copy)
        steps.save(work / "source.json", {"resource": "https://example.com/post", "title": "A post"})
        written = finish.write(work, copy, {"files": drafts})
        for path, text in instead.items():
            (copy / path).write_text((copy / path).read_text() + text)
        try:
            return finish.check(settings, copy, written)._asdict()
        except (finish.Refused, gecko.Broken) as stopped:
            return {"stopped": f"{type(stopped).__name__}: {stopped}"}


given = json.load(sys.stdin)
settings = gecko.Settings(**given["settings"])
if sys.argv[1] == "check":
    print(json.dumps([check(settings, one["drafts"], one["instead"]) for one in given["sets"]]))
else:
    with tempfile.TemporaryDirectory() as folder:
        print(json.dumps(gecko.reads_only(settings, Path(folder, "mcp.json"))))
