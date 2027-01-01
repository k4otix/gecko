"""The steps that need a model. Each gives it a folder of its own and saves what it answered."""
import json
import os
import shutil
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import NamedTuple

import ask
import gecko
import quotes

Failed = ask.Failed
PROMPTS = Path(__file__).parent.parent / "prompts"
SAYS = ["says it", "says part of it", "does not say it"]
MOST_BEHAVIOURS = 60
LINES_BEFORE, LINES_AFTER = 5, 12
STATEMENT_KINDS = ["from the report", "added", "contradicts the report"]
misfit = ask.misfit


def record(**properties) -> dict:
    return {"type": "object", "properties": properties, "required": list(properties), "additionalProperties": False}


def many(items: dict, **limits) -> dict:
    return {"type": "array", "items": items, **limits}


TEXT, NUMBER = {"type": "string"}, {"type": "integer"}
TEXT_OR_NONE, NUMBER_OR_NONE = {"type": ["string", "null"]}, {"type": ["integer", "null"]}

READ = record(behaviours=many(record(what=TEXT, quote=TEXT, platform=TEXT_OR_NONE, traces=many(TEXT),
                                     attack_id=TEXT_OR_NONE, image_page=NUMBER_OR_NONE),
                              maxItems=MOST_BEHAVIOURS))
REQUOTE = record(quotes=many(record(n=NUMBER, quote=TEXT)))
JUDGE = record(verdicts=many(record(n=NUMBER, says={"type": "string", "enum": SAYS}, why=TEXT)))

_DRAFT = dict(path=TEXT, title=TEXT, description=TEXT, tags=many(TEXT), body=TEXT)
PROCEDURE = record(**_DRAFT, techniques=many(TEXT), platforms=many(TEXT), visible_in=many(TEXT))
HUNT = record(**_DRAFT, hypothesis=TEXT, procedures=many(TEXT))
DRAFT = record(procedures=many(PROCEDURE), hunts=many(HUNT))
JUDGE_DRAFTS = record(statements=many(record(path=TEXT, text=TEXT, kind={"type": "string", "enum": STATEMENT_KINDS},
                                             behaviour=NUMBER_OR_NONE)))

DOUBTS = record(errors=many(record(path=TEXT, text=TEXT, why=TEXT)))

KINDS = ["held", "hunted", "probably blind", "thin", "unsupported", "not picked"]
MOST_HUNTS = 3
SHORTLIST = record(
    behaviours=many(record(n=NUMBER, technique=TEXT_OR_NONE, held=TEXT)),
    draft=many(record(behaviours=many(NUMBER), why=TEXT, procedures=many(TEXT)), maxItems=MOST_HUNTS),
    left_out=many(record(behaviours=many(NUMBER), kind={"type": "string", "enum": KINDS}, why=TEXT)))


def load(path: Path):
    return json.loads(path.read_text())


def save(path: Path, value) -> None:
    """All of it or nothing, so that no later step takes a part for a result."""
    part = path.with_name(path.name + ".part")
    part.write_text(json.dumps(value, indent=1, ensure_ascii=False))
    os.replace(part, path)


RESULTS = ["behaviours", "shortlist", "picks", "drafts", "written", "verdicts", "check", "doubts"]


def forget(work: Path, first: str) -> None:
    """Removes a step's result and all that was made from it, so that none outlives a step that fails."""
    for name in RESULTS[RESULTS.index(first):]:
        (work / f"{name}.json").unlink(missing_ok=True)
    (work / "review.md").unlink(missing_ok=True)


def was_cut(behaviours) -> list[str]:
    """Lines for the person, if the reader had to stop."""
    if len(behaviours) < MOST_BEHAVIOURS:
        return []
    return [f"**THE LIST WAS CUT AT {MOST_BEHAVIOURS} BEHAVIOURS**: the report may say more.", ""]


def prompt(name: str) -> str:
    return (PROMPTS / name).read_text()


@contextmanager
def folder_with(*sources: Path, **files):
    """A new folder that holds copies of the files and the values as `<name>.json`, and nothing else."""
    with tempfile.TemporaryDirectory(prefix="draft-hunts-") as name:
        folder = Path(name).resolve()
        for source in sources:
            shutil.copyfile(source, folder / source.name)
        for stem, value in files.items():
            save(folder / f"{stem}.json", value)
        yield folder


class Ours(NamedTuple):
    """What a model is told of this environment."""
    bundle: dict[str, bytes]
    sensors: str

    def put(self, folder: Path) -> None:
        gecko.write_bundle(self.bundle, folder / "bundle")
        sensors = Path(self.sensors).read_text() if self.sensors else "# No sensor file was given: not known.\n"
        (folder / "sensors.yaml").write_text(sensors)


def _place(report: str, behaviour: dict) -> None:
    """Fills in `found`, or why it is not."""
    behaviour["found"] = behaviour["not_found_because"] = None
    if not behaviour["quote"].strip():
        page = behaviour["image_page"]
        behaviour["not_found_because"] = "seen only in an image" if page else "no quote"
        return
    try:
        place = quotes.find(report, behaviour["quote"], behaviour["traces"])
    except quotes.Refused as refused:
        behaviour["not_found_because"] = str(refused)
        return
    if place:
        behaviour["found"] = place._asdict()
    else:
        behaviour["not_found_because"] = "not in the text"


def read(work: Path, command=ask.CLAUDE, timeout=600) -> None:
    forget(work, "behaviours")
    report = (work / "report.txt").read_text()
    with folder_with(work / "report.txt", *sorted(work.glob("pages-*.pdf"))) as folder:
        answer = ask.ask(folder, prompt("read.md"), READ, command, timeout)
        behaviours = [{"n": n, **b} for n, b in enumerate(answer["behaviours"], 1)]
        for behaviour in behaviours:
            _place(report, behaviour)
        again = {b["n"]: b for b in behaviours if b["not_found_because"] and b["quote"].strip()}
        if again:
            asked = [{k: b[k] for k in ("n", "what", "quote", "not_found_because")} for b in again.values()]
            save(folder / "again.json", asked)
            for new in ask.ask(folder, prompt("requote.md"), REQUOTE, command, timeout)["quotes"]:
                if (behaviour := again.get(new["n"])) and new["quote"].strip():
                    behaviour["quote"] = new["quote"]
                    _place(report, behaviour)
    for behaviour in behaviours:
        behaviour["says"] = behaviour["says_why"] = None
    save(work / "behaviours.json", {"behaviours": behaviours})


def _passage(report: str, found: dict) -> str:
    page = report
    if found["page"]:
        page = next(report[m.end():] for m in quotes.MARKER.finditer(report) if int(m[1]) == found["page"])
    lines = page.split("\n")
    at = found["line"] - 1
    return "\n".join(lines[max(0, at - LINES_BEFORE):at + LINES_AFTER])


def judge(work: Path, command=ask.CLAUDE, timeout=600) -> None:
    forget(work, "shortlist")
    report = (work / "report.txt").read_text()
    behaviours = load(work / "behaviours.json")["behaviours"]
    found = {b["n"]: b for b in behaviours if b["found"]}
    if found:
        asked = [{"n": n, "what": b["what"], "quote": b["quote"], "passage": _passage(report, b["found"])}
                 for n, b in found.items()]
        with folder_with(statements=asked) as folder:
            verdicts = ask.ask(folder, prompt("judge.md"), JUDGE, command, timeout)["verdicts"]
        if sorted(v["n"] for v in verdicts) != sorted(found):
            raise Failed("shape: the judge did not answer once for each behaviour")
        for verdict in verdicts:
            found[verdict["n"]].update(says=verdict["says"], says_why=verdict["why"])
    save(work / "behaviours.json", {"behaviours": behaviours})


def supported(behaviour: dict, by_eye: list[int]) -> bool:
    """Whether a draft may rest on it."""
    return behaviour["says"] in SAYS[:2] or behaviour["found"] is None and behaviour["n"] in by_eye


def check_proposal(behaviours: list[dict], proposal: dict) -> None:
    """Each behaviour stands in one place, none is made up, and none is drafted that the judge refused."""
    placed = [n for group in proposal["draft"] + proposal["left_out"] for n in group["behaviours"]]
    known = [b["n"] for b in behaviours]
    wrong = sorted({n for n in known + placed if known.count(n) != 1 or placed.count(n) != 1})
    if wrong:
        raise Failed(f"behaviours {wrong} are not in the proposal exactly once")
    if unknown := sorted({row["n"] for row in proposal["behaviours"]} - set(known)):
        raise Failed(f"the proposal tells of behaviours {unknown}, which there are not")
    drafted = {n for group in proposal["draft"] for n in group["behaviours"]}
    refused = [b["n"] for b in behaviours if b["n"] in drafted and b["says"] == SAYS[2]]
    if refused:
        raise Failed(f"behaviours {refused} are to be drafted, and the report does not say them")


def shortlist(work: Path, ours: Ours, command=ask.CLAUDE, timeout=900) -> None:
    forget(work, "shortlist")
    behaviours = load(work / "behaviours.json")["behaviours"]
    if any(b["found"] and not b["says"] for b in behaviours):
        raise Failed("the judge has not judged these behaviours")
    with folder_with(behaviours=behaviours) as folder:
        ours.put(folder)
        answer = ask.ask(folder, prompt("shortlist.md"), SHORTLIST, command, timeout)
    check_proposal(behaviours, answer)
    save(work / "shortlist.json", answer)


def _save_drafts(work: Path, answer: dict) -> None:
    save(work / "drafts.json", {"files": answer["hunts"] + answer["procedures"]})


def draft(work: Path, ours: Ours, problems: list[str] | None = None, command=ask.CLAUDE, timeout=900) -> None:
    """Drafts what was picked or, with `problems`, mends the drafts of the round before."""
    picks = load(work / "picks.json")
    picked = {n for group in picks["draft"] for n in group["behaviours"]}
    behaviours = [b for b in load(work / "behaviours.json")["behaviours"]
                  if b["n"] in picked and supported(b, picks["confirmed_by_eye"])]
    drafts = load(work / "drafts.json") if problems else None
    forget(work, "drafts")
    if not behaviours:
        return _save_drafts(work, {"procedures": [], "hunts": []})
    files = {"behaviours": behaviours, "picks": {k: picks[k] for k in ("scope", "draft")}}
    if problems:
        files |= {"problems": problems, "drafts": drafts}
    with folder_with(**files) as folder:
        ours.put(folder)
        _save_drafts(work, ask.ask(folder, prompt("draft.md"), DRAFT, command, timeout))


def judge_drafts(work: Path, command=ask.CLAUDE, timeout=900) -> None:
    forget(work, "verdicts")
    drafts = load(work / "drafts.json")["files"]
    if not drafts:
        return save(work / "verdicts.json", {"statements": []})
    behaviours = [{k: b[k] for k in ("n", "what", "quote")} for b in load(work / "behaviours.json")["behaviours"]]
    with folder_with(work / "report.txt", *sorted(work.glob("pages-*.pdf")), drafts=drafts,
                     behaviours=behaviours) as folder:
        answer = ask.ask(folder, prompt("judge-drafts.md"), JUDGE_DRAFTS, command, timeout)
    if {s["path"] for s in answer["statements"]} != {d["path"] for d in drafts}:
        raise Failed("shape: the judge did not judge each draft, or judged another")
    if not {s["behaviour"] for s in answer["statements"]} <= {None, *(b["n"] for b in behaviours)}:
        raise Failed("shape: the judge named a behaviour that is not there")
    save(work / "verdicts.json", answer)


def doubts(work: Path, command=ask.CLAUDE, timeout=900) -> None:
    """What a model that did not write the drafts holds to be technically wrong in them."""
    forget(work, "doubts")
    drafts = load(work / "drafts.json")["files"]
    with folder_with(work / "report.txt", *sorted(work.glob("pages-*.pdf")), drafts=drafts) as folder:
        answer = ask.ask(folder, prompt("doubts.md"), DOUBTS, command, timeout)
    if not {e["path"] for e in answer["errors"]} <= {d["path"] for d in drafts}:
        raise Failed("shape: the doubts are about a document that is not there")
    save(work / "doubts.json", answer)
