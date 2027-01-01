"""Writes the drafts, checks them as a sync would, makes the sheet for the person, and places the files."""
import errno
import json
import os
import re
from pathlib import Path
from typing import NamedTuple

import gecko
import steps

DRAFT_PATH = re.compile(r"\A(hunts|procedures)/[a-z0-9_]{1,60}\.md\Z")
TYPES = {"hunts": ("threat-hunt", steps.HUNT), "procedures": ("attack-procedure", steps.PROCEDURE)}
PROGRAM = 'gecko.callExtension("cyber-gecko", "record_finding", {{ ...gecko.args, hunt_id: "{id}" }});'
CLOSING = """
GECKO does not query your SIEM. You run the query, and the program records what it returned,
from the arguments you pass to `gecko run`.

```javascript
{program}
```
"""


# What a viewer of Markdown makes a picture, a link or a tag of: it can send what the drafter read to an address.
LIVE = re.compile(r"\]\(|\]:|<[A-Za-z/!?]|(?:https?|ftp)://|www\.", re.IGNORECASE)


class Refused(Exception):
    """Nothing of the reply was written."""


def _live(text: str) -> bool:
    """Whether a viewer could make more of the text than text. Inline code is left out where its bounds are sure."""
    lines = text.splitlines()
    unsure = re.search(r"``|\\`", text) or any(line.count("`") % 2 for line in lines)
    for line in lines:
        code = re.findall(r"`[^`]*`", line)
        # A `|` ends a table's cell, also in inline code, and the backticks after it pair otherwise.
        if not unsure and not any("|" in span for span in code):
            line = re.sub(r"`[^`]*`", " ", line)
        if LIVE.search(line):
            return True
    return False


def _document(draft: dict, source: dict) -> str:
    kind = draft["path"].split("/")[0]
    fields = {"title": draft["title"], "description": draft["description"]}
    for key in ("techniques", "platforms", "visible_in", "hypothesis", "procedures"):
        if key in draft:
            fields[key] = draft[key]
    title = "A threat report" if _live(source["title"]) else source["title"]
    fields["sources"] = [{"resource": source["resource"], "title": title}]
    closing = ""
    if kind == "hunts":
        fields |= {"engine": "quickjs", "scopes": ["cyber-gecko:record_finding"]}
        closing = CLOSING.format(program=program(draft["path"]))
    fields["tags"] = draft["tags"]
    # JSON values are YAML too, and no text of the model can end one.
    front = "".join(f"{key}: {json.dumps(value, ensure_ascii=False)}\n" for key, value in fields.items())
    return f"---\ntype: {TYPES[kind][0]}\nstatus: draft\n{front}---\n\n{draft['body'].strip()}\n{closing}"


def program(path: str) -> str:
    return PROGRAM.format(id=path.removesuffix(".md"))


def write(work: Path, bundle: Path, drafts: dict) -> list[str]:
    """Writes all the drafts into the copy `bundle`, or refuses all of them."""
    source, documents = steps.load(work / "source.json"), {}
    for draft in drafts["files"]:
        path = draft.get("path")
        if not isinstance(path, str) or not DRAFT_PATH.match(path):
            raise Refused(f"path: {path!r} is not hunts/<name>.md or procedures/<name>.md, with a name of at most 60 "
                          "lower case letters, digits and `_`")
        if path in documents or (bundle / path).exists():
            raise Refused(f"{path} exists already")
        if wrong := steps.misfit(draft, TYPES[path.split("/")[0]][1], path):
            raise Refused(wrong)
        if "```" in draft["body"] or "~~~" in draft["body"]:
            raise Refused(f"{path} has a code block; give queries as text or inline code")
        if any(_live(text) for value in draft.values() for text in ([value] if isinstance(value, str) else value)):
            raise Refused(f"{path} has a link, a picture or a tag: name addresses in words, and put a "
                          "`<placeholder>` into inline code that stands on one line")
        documents[path] = _document(draft, source)
    for path, text in documents.items():
        (bundle / path).parent.mkdir(exist_ok=True)
        (bundle / path).write_text(text)
    steps.save(work / "written.json", sorted(documents))
    return sorted(documents)


class Found(NamedTuple):
    """What a sync would say of the drafts."""
    refused: list[str]
    warnings: list[str]


def _names(message: str, path: str) -> bool:
    """Whether a message of GECKO's is about this file, by its path or its concept's id."""
    concept = re.escape(path.removesuffix(".md"))
    return re.search(rf"(?<![\w/.-]){concept}(\.md)?(?![\w/-])", message) is not None


def check(settings: gecko.Settings, bundle: Path, written: list[str]) -> Found:
    """What a sync of the copy `bundle` would say. Raises what is no fault of the drafts'."""
    reply = gecko.check_sync(settings, bundle)
    if error := reply.get("error"):
        message = f"{error.get('code')}: {error.get('message')}"
        if any(_names(message, path) for path in written):
            return Found([message], [])
        raise gecko.Broken("GECKO refuses the bundle with the drafts in it, and names none of them", message)
    added = {concept["id"]: concept for concept in reply["added"]}
    for path in written:
        concept = path.removesuffix(".md")
        if concept not in added:
            raise Refused(f"the database still holds {concept}, whose file is gone: sync the bundle first")
        expected = program(path) if path.startswith("hunts/") else ""
        if (added[concept]["program"] or "").strip() != expected:
            raise Refused(f"{path} holds another program than the template's")
    return Found([], [w for w in reply["warnings"] if any(_names(w, path) for path in written)])


def place(bundle: Path, held: dict[str, bytes], copy: Path, written: list[str]) -> list[str]:
    """Makes the drafts' files in the person's bundle, all or none, and opens none that is there. Returns what
    changed in the bundle since it was read as `held`."""
    now = gecko.read_bundle(bundle)
    changed = sorted(path for path in now.keys() | held.keys() if now.get(path) != held.get(path))
    folder_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    root = os.open(bundle, os.O_RDONLY | os.O_DIRECTORY)
    folders, made, undo = {}, None, []
    try:
        for path in written:
            made = path
            kind, name = path.split("/")
            if kind not in folders:
                try:
                    os.mkdir(kind, dir_fd=root)
                    undo.append((os.rmdir, kind, root))
                except FileExistsError:
                    pass
                folders[kind] = os.open(kind, folder_flags, dir_fd=root)
            content = (copy / path).read_bytes()
            file = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644, dir_fd=folders[kind])
            undo.append((os.unlink, name, folders[kind]))
            with open(file, "wb") as out:
                out.write(content)
    except BaseException as failed:
        for remove, name, folder in reversed(undo):
            remove(name, dir_fd=folder)
        if isinstance(failed, FileExistsError):
            raise Refused(f"{made} exists already in your bundle") from None
        if isinstance(failed, OSError) and failed.errno in (errno.ELOOP, errno.ENOTDIR):
            raise Refused(f"the folder of {made} in your bundle is a link or no folder") from None
        raise
    finally:
        for folder in (root, *folders.values()):
            os.close(folder)
    return changed


def _checked(behaviour: dict, by_eye: list[int]) -> str:
    eye = "you confirmed it" if behaviour["n"] in by_eye else "NOT CONFIRMED"
    if found := behaviour["found"]:
        where = f"p. {found['page']}" if found["page"] else f"line {found['line']}"
        return f"found, {where} | {behaviour['says']}"
    if behaviour["image_page"]:
        return f"image, p. {behaviour['image_page']}, {eye}"
    return f"quote not found ({behaviour['not_found_because']}), {eye}"


def one_line(text: str) -> str:
    """The text on one line, in which no viewer of Markdown finds a picture, a link or a tag."""
    line = re.sub(r"(\\*)([<\[\]])", r"\1\1\\\2", " ".join(text.split()))
    return re.sub(r"(?i)(://)|(?<=www)(\.)", r"\\\g<0>", line)


def _behaviour(behaviour: dict, by_eye: list[int]) -> list[str]:
    lines = [f"- {behaviour['n']}. {one_line(behaviour['what'])} | {_checked(behaviour, by_eye)}"]
    if behaviour["quote"]:
        lines.append(f"  - quote: \"{one_line(behaviour['quote'])}\"")
    if behaviour["says"] not in (None, "says it"):
        lines.append(f"  - the judge: {one_line(behaviour['says_why'])}")
    return lines


def _draft(draft: dict, statements: list[dict], errors: list[dict], behaviours: dict, by_eye: list[int]) -> list[str]:
    """One draft: what contradicts the report first, then what is from it, then what was added."""
    lines = [f"## {one_line(draft['path'])}", "", one_line(draft.get("hypothesis") or draft["title"]), ""]
    of = {kind: [s for s in statements if s["kind"] == kind] for kind in steps.STATEMENT_KINDS}
    told, false, added = of["from the report"], of["contradicts the report"], of["added"]
    if false:
        lines += ["**CONTRADICTS THE REPORT**", "", *(f"- {one_line(s['text'])}" for s in false), ""]
    if errors:
        lines += ["**DOUBTED**", "", "A model said so from memory. Check before you change anything.", ""]
        lines += [f"- {one_line(e['text'])}: {one_line(e['why'])}" for e in errors]
        lines.append("")
    lines += ["**FROM THE REPORT**", ""]
    for n in sorted({s["behaviour"] for s in told if s["behaviour"] is not None}):
        lines += _behaviour(behaviours[n], by_eye)
        lines += [f"  - the draft: {one_line(s['text'])}" for s in told if s["behaviour"] == n]
    lines += [f"- in the report, but under no behaviour: {one_line(s['text'])}"
              for s in told if s["behaviour"] is None]
    return [*lines, "", "**ADDED BY THE AGENT**", "", *(f"- {one_line(s['text'])}" for s in added), ""]


def counts(work: Path) -> str:
    """How many statements the sheet has of each kind, in none of their words."""
    kinds = [s["kind"] for s in steps.load(work / "verdicts.json")["statements"]]
    told, false, added = (kinds.count(k) for k in ("from the report", "contradicts the report", "added"))
    line = f"{told} from the report, {false} that contradict it, {added} added by the agent"
    doubts = work / "doubts.json"
    return line + (f", {len(steps.load(doubts)['errors'])} doubted" if doubts.exists() else "")


def sheet(work: Path) -> None:
    """Made from what the steps saved, and never from what the drafting process says of itself."""
    source, picks = steps.load(work / "source.json"), steps.load(work / "picks.json")
    behaviours = {b["n"]: b for b in steps.load(work / "behaviours.json")["behaviours"]}
    statements = steps.load(work / "verdicts.json")["statements"]
    by_eye = picks["confirmed_by_eye"]
    lines = [f"# {one_line(source['title'])}", "", source["resource"], "", f"Scope: {one_line(picks['scope'])}", ""]
    if source["pictures"]:
        lines += [f"The post has {source['pictures']} pictures. Nobody looked at them: what only they show is missing.", ""]
    lines += steps.was_cut(behaviours)
    check = steps.load(work / "check.json")
    for what, said in (("REFUSED, AND NOT PLACED", check["refused"]), ("A SYNC WARNS", check["warnings"])):
        if said:
            lines += [f"**{what}**", "", *(f"- {one_line(s)}" for s in said), ""]
    doubts = steps.load(work / "doubts.json") if (work / "doubts.json").exists() else None
    if doubts is None:
        lines += ["Nobody looked for technical errors in the drafts.", ""]
    drafts = steps.load(work / "drafts.json")["files"]
    if not drafts:
        lines += ["No draft was written.", ""]
    for draft in drafts:
        about = [[s for s in some if s["path"] == draft["path"]] for some in (statements, (doubts or {}).get("errors", []))]
        lines += _draft(draft, *about, behaviours, by_eye)
    told = {s["behaviour"] for s in statements if s["kind"] == steps.STATEMENT_KINDS[0]}
    if silent := [n for group in picks["draft"] for n in group["behaviours"] if n not in told]:
        lines += ["## PICKED, BUT IN NO DRAFT", "", "No statement in a draft rests on these.", ""]
        lines += [line for n in silent for line in _behaviour(behaviours[n], by_eye)]
        lines.append("")
    lines += ["## LEFT OUT", ""]
    for group in picks["left_out"]:
        lines += [f"**{group['kind']}**: {one_line(group['why'])}", ""]
        for n in group["behaviours"]:
            lines += _behaviour(behaviours[n], by_eye)
        lines.append("")
    (work / "review.md").write_text("\n".join(lines))
