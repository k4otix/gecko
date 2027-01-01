"""The three commands: `start`, `pick` and `draft`. They print where a result is, and none of the post's words,
since whoever runs them may be an agent that has a shell."""
import argparse
import os
import re
import shutil
import signal
import subprocess
import sys
import traceback
from importlib.util import find_spec
from pathlib import Path

import ask
import extract
import finish
import gecko
import steps
from finish import one_line

FOLDER = "draft-hunts"
NAME = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]*\Z")


class Stopped(Exception):
    """The command goes no further. What it says holds none of the post's words."""


def _groups(behaviours: dict, groups: list[dict], title) -> list[str]:
    lines = []
    for at, group in enumerate(groups, 1):
        lines += [f"## {title(at, group)}", "", one_line(group["why"]), ""]
        if group.get("procedures"):
            lines += [f"Uses what is held: {one_line(', '.join(group['procedures']))}", ""]
        for n in group["behaviours"]:
            b = behaviours[n]
            lines.append(f"- {n}. {one_line(b['what'])} ({one_line(b['technique'] or 'no technique')})")
            lines.append(f"  - {one_line(b['held'])}")
            if b["says"] not in (None, "says it"):
                lines.append(f"  - the judge: {b['says']}: {one_line(b['says_why'])}")
            if not b["found"]:
                where = f"picture on p. {b['image_page']}" if b["image_page"] else b["not_found_because"]
                lines.append(f"  - CHECK BY EYE: {where}" + (f": \"{one_line(b['quote'])}\"" if b["quote"] else ""))
        lines.append("")
    return lines


def show_shortlist(work: Path) -> None:
    """`shortlist.md`, which the person picks from."""
    proposal = steps.load(work / "shortlist.json")
    behaviours = {b["n"]: dict(b) for b in steps.load(work / "behaviours.json")["behaviours"]}
    for row in proposal["behaviours"]:
        behaviours[row["n"]] |= {"technique": row["technique"], "held": row["held"]}
    for behaviour in behaviours.values():
        behaviour.setdefault("technique", None)
        behaviour.setdefault("held", "nothing looked up")
    source = steps.load(work / "source.json")
    lines = [f"# {one_line(source['title'])}", "", source["resource"], "", *steps.was_cut(behaviours)]
    lines += _groups(behaviours, proposal["draft"], lambda at, _: f"Draft {at}")
    lines += _groups(behaviours, proposal["left_out"], lambda _, group: f"Left out: {group['kind']}")
    (work / "shortlist.md").write_text("\n".join(lines))


def pick(work: Path, draft: list[int], by_eye: list[int], scope: str) -> None:
    """Writes what the person chose. `draft` numbers the groups of the shortlist from 1."""
    steps.forget(work, "picks")
    behaviours = steps.load(work / "behaviours.json")["behaviours"]
    proposal = steps.load(work / "shortlist.json")
    steps.check_proposal(behaviours, proposal)
    unchecked = {b["n"] for b in behaviours if not b["found"]}
    if unknown := set(draft) - set(range(1, len(proposal["draft"]) + 1)):
        raise Stopped(f"the shortlist has no draft {sorted(unknown)}")
    if wrong := set(by_eye) - unchecked:
        raise Stopped(f"behaviours {sorted(wrong)} are not to be checked by eye")
    chosen, left_out = [], list(proposal["left_out"])
    for at, group in enumerate(proposal["draft"], 1):
        if at not in draft:
            left_out.append({"behaviours": group["behaviours"], "kind": "not picked", "why": "You did not pick it."})
            continue
        unconfirmed = [n for n in group["behaviours"] if n in unchecked and n not in by_eye]
        if unconfirmed:
            left_out.append({"behaviours": unconfirmed, "kind": "unsupported", "why": "Nobody confirmed it by eye."})
        if rest := [n for n in group["behaviours"] if n not in unconfirmed]:
            chosen.append({**group, "behaviours": rest})
    steps.save(work / "picks.json", {"scope": scope, "draft": chosen, "left_out": left_out,
                                     "confirmed_by_eye": sorted(by_eye)})


def _missing(settings: gecko.Settings) -> list[str]:
    """What the later steps need and is not there."""
    wrong = []
    if not shutil.which("claude"):
        wrong.append("`claude` is not on the PATH")
    elif subprocess.run(["claude", "--version"], capture_output=True, stdin=subprocess.DEVNULL).returncode:
        wrong.append("`claude --version` fails")
    if "://" not in settings.source and not Path(settings.source).is_file():
        wrong.append(f"there is no file {settings.source}")
    if settings.source.lower().endswith(".pdf") and not find_spec("pypdf"):
        wrong.append(extract.NO_PYPDF)
    if settings.sensors and not Path(settings.sensors).is_file():
        wrong.append(f"there is no sensor file {settings.sensors}")
    if settings.sensors and Path(settings.sensors).is_file():
        try:
            Path(settings.sensors).read_text()
        except UnicodeDecodeError:
            wrong.append(f"{settings.sensors} is not text")
    if not Path(settings.bundle).is_dir():
        wrong.append(f"there is no bundle {settings.bundle}")
    if not Path(settings.config).is_file():
        return [*wrong, f"there is no config {settings.config}: name it with --config"]
    if not settings.gecko:
        return [*wrong, "`gecko` is not on the PATH: name it with --gecko"]
    try:
        if settings.server:
            tools = gecko.offered(gecko.server_command(settings))
            gecko.need_reads(settings, tools)
        else:
            wrong.append("`gecko-mcp` is neither beside `gecko` nor on the PATH")
    except gecko.Broken as broken:
        wrong.append(str(broken))
    try:
        if Path(settings.bundle).is_dir():
            if late := _sound(settings, Path(settings.bundle)):
                documents = "1 document of your bundle is" if late == 1 else f"{late} documents of your bundle are"
                print(f"{documents} not in the database as it stands: the shortlist may say that nothing is held "
                      "for what they cover. `gecko sync` first to have them counted.")
        reply = gecko.run(settings, "query", gecko.TECHNIQUE)
        if "error" in reply:
            wrong.append(f"`gecko query` fails: {reply['error'].get('message')}")
        elif not reply.get("documents"):
            wrong.append(f"the database {settings.database} holds no ATT&CK techniques: load them with `gecko sync-stix`")
    except gecko.Broken as broken:
        wrong.append(str(broken))
    return wrong


def _sound(settings: gecko.Settings, bundle: Path) -> int:
    """Refuses a bundle that no sync takes as it stands. Returns how many of its documents a sync would write."""
    reply = gecko.check_sync(settings, bundle)
    if error := reply.get("error"):
        raise gecko.Broken(f"`gecko sync --check` refuses your bundle as it is: {error.get('message')}")
    return len(reply["added"] + reply["updated"])


def start(work: Path, settings: gecko.Settings) -> None:
    bundle = Path(settings.bundle).resolve()
    if work.resolve().is_relative_to(bundle):
        raise Stopped(f"{work} would be inside the bundle, and a sync would read it: run this in another folder")
    if work.exists() and steps.load(work / "settings.json") != settings._asdict():
        raise Stopped(f"{work} was made from another post or with other settings: choose another name")
    if wrong := _missing(settings):
        raise Stopped("\n- ".join(["this is missing:", *wrong]))
    if not work.exists():
        work.parent.mkdir(exist_ok=True)
        if not (ignore := work.parent / ".gitignore").exists():
            ignore.write_text("*\n")
        extract.extract(settings.source, work, settings=settings._asdict())
    command = ask.locked(settings.model)
    if not (work / "behaviours.json").exists():
        steps.read(work, command)
    if any(b["found"] and not b["says"] for b in steps.load(work / "behaviours.json")["behaviours"]):
        steps.judge(work, command)
    if not (work / "shortlist.json").exists():
        ours = steps.Ours(gecko.read_bundle(bundle), settings.sensors)
        steps.shortlist(work, ours, [*command, *gecko.reads_only(settings, work / "mcp.json")])
    show_shortlist(work)
    print(f"The shortlist to pick from: {work / 'shortlist.md'}")


def _round(work: Path, settings: gecko.Settings, held: dict[str, bytes], copy: Path, command: list[str]) -> list[str]:
    """Writes the drafts into a new copy of the bundle, judges and checks them; returns what is to be mended."""
    shutil.rmtree(copy.parent, ignore_errors=True)
    gecko.write_bundle(held, copy)
    try:
        written = finish.write(work, copy, steps.load(work / "drafts.json"))
    except finish.Refused as refused:
        steps.save(work / "verdicts.json", {"statements": []})
        steps.save(work / "check.json", {"refused": [str(refused)], "warnings": []})
        return [str(refused)]
    steps.judge_drafts(work, command)
    false = [f"{s['path']}: contradicts the report: {s['text']}"
             for s in steps.load(work / "verdicts.json")["statements"] if s["kind"] == steps.STATEMENT_KINDS[2]]
    found = finish.check(settings, copy, written)
    steps.save(work / "check.json", found._asdict())
    # A warning can be as it should be, such as a log source that is not collected.
    return [*found.refused, *false, *found.warnings] if found.refused or false else []


def draft(work: Path, settings: gecko.Settings, doubts: bool) -> None:
    if not (work / "picks.json").exists():
        raise Stopped("nothing is picked yet: run `pick` first")
    steps.forget(work, "drafts")
    bundle = Path(settings.bundle)
    held = gecko.read_bundle(bundle)
    copy = gecko.copy_of(settings, work)
    shutil.rmtree(copy.parent, ignore_errors=True)
    gecko.write_bundle(held, copy)
    _sound(settings, copy)
    command = ask.locked(settings.model)
    drafting = [*command, *gecko.reads_only(settings, work / "mcp.json")]
    ours = steps.Ours(held, settings.sensors)
    steps.draft(work, ours, command=drafting)
    if problems := _round(work, settings, held, copy, command):
        print(f"{len(problems)} problems go back to the drafter, once.")
        steps.draft(work, ours, problems, command=drafting)
        _round(work, settings, held, copy, command)
    if doubts and steps.load(work / "drafts.json")["files"]:
        try:
            steps.doubts(work, command)
        except ask.Failed as failed:
            (work / "failed.txt").write_text(str(failed))
            print(f"Nobody looked for technical errors: the step failed. What it said: {work / 'failed.txt'}")
    finish.sheet(work)
    print(f"The sheet to judge the drafts by: {work / 'review.md'}")
    print(f"Its statements: {finish.counts(work)}.")
    if steps.load(work / "check.json")["refused"]:
        raise Stopped(f"a draft is still refused, so none is in your bundle. They are in {copy}")
    written = steps.load(work / "written.json")
    changed = finish.place(bundle, held, copy, written)
    for path in changed:
        print(f"Changed in your bundle meanwhile, by somebody else: {path}")
    print("\n".join(["New in your bundle, each with `status: draft`:", *(f"  {path}" for path in written)])
          if written else "No draft was written.")


def _numbers(text: str) -> list[int]:
    return [int(n) for n in text.split(",") if n.strip()]


def _arguments(usage: str) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=usage, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    one = commands.add_parser("start", help="read the post and propose hunts; again, to go on where it stopped")
    one.add_argument("name")
    one.add_argument("source", help="an https address, or a saved PDF or HTML file")
    one.add_argument("--bundle", required=True, help="the OKF bundle that the drafts are for")
    one.add_argument("--database", required=True, help="the database with ATT&CK that the bundle is synced to")
    one.add_argument("--sensors", help="the file that `gecko sync-sensors` loaded")
    one.add_argument("--gecko", default="gecko", help="the `gecko` command, if not on the PATH")
    one.add_argument("--config", default="gecko.toml", help="GECKO's config (./gecko.toml)")
    one.add_argument("--model", default=ask.MODEL, help=f"the model ({ask.MODEL}, the only one tried)")
    two = commands.add_parser("pick", help="choose from the shortlist")
    two.add_argument("name")
    two.add_argument("--draft", type=_numbers, required=True, help="the numbers of the drafts, such as 1,3")
    two.add_argument("--by-eye", type=_numbers, default=[], help="the behaviours that you confirmed by eye")
    two.add_argument("--scope", required=True, help="where to hunt, and over which days")
    three = commands.add_parser("draft", help="write, judge and check the drafts, and place them")
    three.add_argument("name")
    three.add_argument("--no-doubts", action="store_true", help="do not look for technical errors")
    return parser.parse_args()


def _settings(given: argparse.Namespace) -> gecko.Settings:
    remote = "://" in given.source
    command = os.path.abspath(found) if (found := shutil.which(given.gecko)) else ""
    return gecko.Settings(
        source=given.source if remote else os.path.abspath(given.source), bundle=gecko.folder_itself(given.bundle),
        database=given.database, sensors=os.path.abspath(given.sensors) if given.sensors else "", gecko=command,
        server=gecko.find_server(command), config=os.path.abspath(given.config), model=given.model)


def _run(given: argparse.Namespace, work: Path) -> None:
    if given.command == "start":
        return start(work, _settings(given))
    if not work.exists():
        raise Stopped(f"there is no {work}: run `start` first")
    if given.command == "pick":
        if not (work / "shortlist.json").exists():
            raise Stopped("there is no shortlist yet: run `start` again")
        pick(work, given.draft, given.by_eye, given.scope)
        print("Picked. `draft` writes them.")
    else:
        draft(work, gecko.Settings(**steps.load(work / "settings.json")), not given.no_doubts)


def _stop(sent, _) -> None:
    raise SystemExit(128 + sent)


def main(usage: str) -> None:
    given = _arguments(usage)
    for sent in (signal.SIGTERM, signal.SIGHUP):
        # Under `nohup` a terminal that closes is to be ignored.
        if signal.getsignal(sent) != signal.SIG_IGN:
            signal.signal(sent, _stop)
    if not NAME.match(given.name):
        sys.exit("a name has letters, digits, `.`, `_` and `-`, and begins with a letter or digit")
    work = Path.cwd() / FOLDER / given.name
    said, detail = None, ""
    try:
        _run(given, work)
    except KeyboardInterrupt:
        said = "stopped"
    except (Stopped, extract.Stop, finish.Refused, FileNotFoundError) as stopped:
        said = str(stopped)
    except gecko.Broken as broken:
        said, detail = str(broken), broken.detail
    except ask.Failed as failed:
        said = "a model gave no answer that can be used (if it was the first, is `claude` signed in?)"
        detail = str(failed)
    except Exception as failed:
        said, detail = f"{type(failed).__name__}, which was not expected", traceback.format_exc()
    if ask.SPENT:
        dollars, seconds = (sum(spent[key] for spent in ask.SPENT) for key in ("usd", "seconds"))
        print(f"This took {len(ask.SPENT)} answers, ${dollars:.2f} at list prices and {seconds} s of model time.")
    if detail and work.exists():
        (work / "failed.txt").write_text(detail)
        said += f". What it said, which can hold the post's words: {work / 'failed.txt'}"
    if said:
        sys.exit(said)
