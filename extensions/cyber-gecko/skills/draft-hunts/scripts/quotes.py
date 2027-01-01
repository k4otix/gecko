"""Says whether a quote stands in a report, by exact match after normalization."""
import re
import unicodedata
from typing import NamedTuple

MARKER = re.compile(r"\f\[page (\d+)\]\n")
# A hyphen at a line's end: it may belong to the word or only to the line break.
BREAK = "\x01"
PLAIN = {ord(c): "'" for c in "\u2018\u2019\u201a\u201b\u2032"}
PLAIN |= {ord(c): '"' for c in "\u201c\u201d\u201e\u201f\u2033\u00ab\u00bb"}
PLAIN |= {ord(c): "-" for c in "\u2010\u2011\u2012\u2013\u2014\u2015\u2212"}
# Soft hyphen, zero-width characters, byte order mark.
INVISIBLE = "\u00ad\u200b\u200c\u200d\u2060\ufeff"
LINE_HYPHEN = re.compile(r"(?<=\w)[-\u00ad\u2010-\u2015][ \t]*\n\s*(?=\S)")


class Place(NamedTuple):
    page: int | None
    line: int


class Refused(Exception):
    """The quote cannot prove anything: `ellipsis` or `too short`."""


def plain(text: str) -> str:
    text = unicodedata.normalize("NFKC", text).translate(PLAIN)
    return "".join(c for c in text if c not in INVISIBLE)


def words(text: str) -> str:
    """The text as quotes are compared, its whitespace runs made one space."""
    return " ".join(plain(text).split())


def _normalized(report: str) -> tuple[str, list[int]]:
    """The report's normalized text and, for each character of it, its place in the report."""
    report = MARKER.sub(lambda m: " " * len(m[0]), report)
    breaks = {m.start(): m.end() for m in LINE_HYPHEN.finditer(report)}
    out, places, at = [], [], 0
    while at < len(report):
        if at in breaks:
            out.append(BREAK)
            places.append(at)
            at = breaks[at]
            continue
        end = at + 1
        while end < len(report) and unicodedata.combining(report[end]):
            end += 1
        for c in plain(report[at:end]):
            if not c.isspace():
                out.append(c)
                places.append(at)
            elif out and out[-1] != " ":
                out.append(" ")
                places.append(at)
        at = end
    return "".join(out), places


def _pattern(quote: str) -> re.Pattern:
    # A quote may itself hold the line's end, as `sch- tasks`.
    parts = [f"(?:- |{BREAK})" if c == "- " else f"[-{BREAK}]" if c == "-" else re.escape(c)
             for c in re.findall(r"- |.", quote, re.DOTALL)]
    start = r"(?<!\w)" if re.match(r"\w", quote) else ""
    end = r"(?!\w)" if re.search(r"\w\Z", quote) else ""
    return re.compile(start + f"{BREAK}?".join(parts) + end)


def find(report: str, quote: str, traces: list[str]) -> Place | None:
    quote = words(quote)
    if "..." in quote:
        raise Refused("ellipsis")
    if not quote or len(quote.split()) < 4 and quote not in map(words, traces):
        raise Refused("too short")
    text, places = _normalized(report)
    found = _pattern(quote).search(text)
    if not found:
        return None
    at = places[found.start()]
    page, start = None, 0
    for marker in MARKER.finditer(report, 0, at):
        page, start = int(marker[1]), marker.end()
    return Place(page, report.count("\n", start, at) + 1)
