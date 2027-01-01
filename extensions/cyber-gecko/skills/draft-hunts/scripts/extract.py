"""Saves a post as it came and writes its text. No model is involved."""
import html
import io
import json
import os
import re
import stat
import tempfile
import urllib.error
import urllib.request
from html.parser import HTMLParser
from pathlib import Path

from quotes import words

MOST_BYTES = 50 * 1024 * 1024
FEWEST_WORDS = 200
# A menu or a page mark is a line too, and says nothing.
WORDS_IN_A_SENTENCE = 8
PAGES_IN_A_PART = 10
RESTRICTED = re.compile(r"\bT\s*L\s*P\W{0,5}(R\s*E\s*D\b|A\s*M\s*B\s*E\s*R\W{0,5}S\s*T\s*R\s*I\s*C\s*T\b)", re.IGNORECASE)
SHOWN_ATTRIBUTES = ("alt", "title", "content", "aria-label")
LEFT_OUT = {"script", "style", "noscript", "nav", "header", "footer"}
INLINE = {"a", "abbr", "b", "bdi", "bdo", "cite", "code", "del", "em", "font", "i", "ins", "kbd", "label",
          "mark", "q", "s", "samp", "small", "span", "strong", "sub", "sup", "time", "tt", "u", "var", "wbr"}


class Stop(Exception):
    """The post goes no further. What it says holds none of the post's words."""


SAVE_IT = "open it in a browser, print it to PDF, and give that file"
NO_TEXT = f"no text: the post has hardly any, perhaps since a script draws the page; {SAVE_IT}"
NO_PYPDF = ("a PDF needs `pypdf`: run `python3 -m venv draft-hunts-env && draft-hunts-env/bin/pip install "
            f"-r {Path(__file__).resolve().parent.parent / 'requirements-pdf.txt'}`, and then this with "
            "`draft-hunts-env/bin/python`")


class Page(HTMLParser):
    """`text` is for the reader. `shown` also has the parts of the page that `text` leaves out, `hidden` the
    comments and attributes, and `all_text` both, in their order."""

    def __init__(self):
        super().__init__()
        self.text, self.shown, self.hidden, self.all_text, self.title = [], [], [], [], ""
        self.skipped, self.pre, self.in_title, self.pictures = [], 0, False, 0

    def _hide(self, text):
        self.hidden.append(f"\n{text}\n")
        self.all_text.append(f"\n{text}\n")

    def _add(self, text):
        self.shown.append(text)
        self.all_text.append(text)
        if not self.skipped and not self.in_title:
            self.text.append(text)

    def handle_comment(self, data):
        self._hide(data)

    def handle_starttag(self, tag, attrs):
        for name, value in attrs:
            if name in SHOWN_ATTRIBUTES and value:
                self._hide(value)
        if tag in LEFT_OUT:
            self.skipped.append(tag)
        elif tag == "title" and not self.title:
            self.in_title = True
        elif tag == "pre":
            self.pre += 1
        if tag == "img":
            alt = (dict(attrs).get("alt") or "").strip()
            if not self.skipped:
                self.pictures += 1
                self.text.append(f"\n[picture] {alt}\n")
        elif tag in ("td", "th"):
            self._add("\t")
        elif tag not in INLINE:
            self._add("\n")

    def handle_endtag(self, tag):
        if tag in self.skipped:
            while self.skipped.pop() != tag:
                pass
        elif tag == "title":
            self.in_title = False
        elif tag == "pre":
            self.pre = max(0, self.pre - 1)
        if tag not in INLINE and tag not in ("td", "th"):
            self._add("\n")

    def handle_data(self, data):
        if self.in_title:
            self.title += data
        self._add(data if self.pre else re.sub(r"\s+", " ", data))


def _tidy(text: str) -> str:
    lines = [line.rstrip() for line in text.replace("\f", "\n").splitlines()]
    return re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).strip() + "\n"


def _fetch(source: str) -> bytes:
    if source.startswith("https://"):
        request = urllib.request.Request(source, headers={"User-Agent": "Mozilla/5.0"})
        try:
            with urllib.request.urlopen(request, timeout=60) as reply:
                if not reply.url.startswith("https://"):
                    raise Stop(f"{source} leads to an address that is not https")
                content = reply.read(MOST_BYTES + 1)
        except urllib.error.HTTPError as refused:
            raise Stop(f"the site refused the download ({refused.code}): {SAVE_IT}") from None
        except OSError as failed:
            raise Stop(f"the download failed ({type(failed).__name__}): {SAVE_IT}") from None
    elif "://" in source:
        raise Stop(f"{source} is not an https address")
    else:
        if not stat.S_ISREG(os.stat(source).st_mode):
            raise Stop(f"{source} is not a file")
        with open(source, "rb") as file:
            content = file.read(MOST_BYTES + 1)
    if len(content) > MOST_BYTES:
        raise Stop(f"{source} is larger than {MOST_BYTES} bytes")
    return content


def _html(content: bytes):
    charset = re.search(rb"charset=[\"']?([\w-]+)", content[:4096])
    page = Page()
    page.feed(content.decode(charset[1].decode() if charset else "utf-8", errors="replace"))
    page.close()
    marked = ["".join(some) for some in (page.shown, page.hidden, page.all_text)]
    return _tidy("".join(page.text)), marked, " ".join(page.title.split()), page.pictures


def _held(annotation) -> dict[str, str]:
    """The texts of an annotation by their keys, with what a form field has from its parents."""
    held, seen = {}, []
    while hasattr(annotation, "keys") and annotation not in seen:
        seen.append(annotation)
        for key in annotation:
            # Text that pypdf could not decode is bytes.
            if key not in held and isinstance(value := annotation[key], (str, bytes)):
                held[key] = value if isinstance(value, str) else value.decode("latin-1")
        annotation = annotation["/Parent"] if "/Parent" in annotation else None
    return held


def _beside_the_pages(pdf) -> list[str]:
    """What a PDF says outside the text of its pages: its properties, and its comments, stamps and form fields."""
    from pypdf.generic import DictionaryObject, StreamObject
    # A property or a field may itself be named TLP.
    beside = [f"{key[1:]}: {value}" for key, value in (pdf.metadata or {}).items()]
    if "/Metadata" in pdf.root_object and isinstance(xmp := pdf.root_object["/Metadata"], StreamObject):
        data = xmp.get_data()
        beside.append(html.unescape(data.decode(json.detect_encoding(data), errors="replace")))
    for page in pdf.pages:
        for annotation in page.annotations or []:
            annotation = annotation.get_object()
            if not isinstance(annotation, DictionaryObject):
                continue
            held = _held(annotation)
            beside += [*held.values(), f"{held.get('/T', '')}: {held.get('/V', '')}"]
            # A stamp's words may be only in how it is drawn.
            looks = annotation["/AP"] if "/AP" in annotation else None
            drawn = looks["/N"] if isinstance(looks, DictionaryObject) and "/N" in looks else None
            if isinstance(drawn, StreamObject):
                beside.append(page.extract_xform_text(drawn))
    return beside


def _pdf(content: bytes):
    try:
        from pypdf import PdfReader, PdfWriter
    except ImportError:
        raise Stop(NO_PYPDF) from None
    pdf = PdfReader(io.BytesIO(content))
    pages = [_tidy(page.extract_text()) for page in pdf.pages]
    text = "".join(f"\f[page {n}]\n{page}" for n, page in enumerate(pages, 1))
    title = str((pdf.metadata or {}).get("/Title") or "").strip()
    parts = {}
    for start in range(0, len(pdf.pages), PAGES_IN_A_PART):
        end = min(start + PAGES_IN_A_PART, len(pdf.pages))
        part, out = PdfWriter(), io.BytesIO()
        for page in pdf.pages[start:end]:
            part.add_page(page)
        part.write(out)
        parts[f"pages-{start + 1:03}-{end:03}.pdf"] = out.getvalue()
    return text, [text, *_beside_the_pages(pdf)], title, parts


def extract(source: str, work: Path, **more) -> None:
    """Makes the work folder, with each value of `more` as `<name>.json`; or makes nothing."""
    content = _fetch(source)
    if content.startswith(b"%PDF"):
        name, pictures = "post.pdf", None
        try:
            text, marked, title, parts = _pdf(content)
        except Stop:
            raise
        except Exception as failed:
            raise Stop(f"the PDF cannot be read ({type(failed).__name__})") from None
    else:
        name, parts = "post.html", {}
        text, marked, title, pictures = _html(content)
    if any(RESTRICTED.search(words(some)) for some in marked):
        raise Stop("restricted: the post is marked TLP:RED or TLP:AMBER+STRICT, and is given to no model")
    lengths = (len(line.split()) for line in text.splitlines())
    if sum(n for n in lengths if n >= WORDS_IN_A_SENTENCE) < FEWEST_WORDS:
        raise Stop(NO_TEXT)
    files = {name: content, **parts, "report.txt": text.encode()}
    name = Path(source).name
    about = {"resource": source if source.startswith("https://") else name, "title": title or name,
             "pictures": pictures}
    for stem, value in {"source": about, **more}.items():
        files[f"{stem}.json"] = json.dumps(value, indent=1, ensure_ascii=False).encode()
    work.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work.parent, prefix=".") as folder:
        part = Path(folder, "part")
        part.mkdir()
        for file, data in files.items():
            (part / file).write_bytes(data)
        part.rename(work)
