//! Link and code block extraction from markdown bodies.
//!
//! Extracts markdown links and code fences from concept bodies, and resolves relative
//! link paths to concept IDs.

use std::collections::HashSet;

use pulldown_cmark::{CodeBlockKind, CowStr, Event, LinkType, Options, Parser, Tag, TagEnd};

use super::types::{CitationOrigin, CitationTarget, OkfCitation, OkfLink, ScriptEngine};

/// How a concept body is read (OKF §4.2): CommonMark with GFM tables and `[^label]`
/// footnotes. Old-style footnotes report every reference, defined or not, so a
/// reference to a label with no `sources` id can be warned about.
const OKF_MARKDOWN: Options = Options::ENABLE_TABLES.union(Options::ENABLE_OLD_FOOTNOTES);

/// The Markdown events of a body, each with its source range.
fn events(body: &str) -> pulldown_cmark::OffsetIter<'_> {
    Parser::new_ext(body, OKF_MARKDOWN).into_offset_iter()
}

/// Everything extracted from a concept's Markdown body in one event pass.
#[derive(Debug, Default)]
pub struct BodyExtract {
    pub program: Option<String>,
    pub links: Vec<OkfLink>,
    pub citations: Vec<OkfCitation>,
    pub footnote_labels: Vec<String>,
}

/// Extracts a concept's executable program (when `engine` is `Some`), internal
/// concept links, external citations, and distinct footnote reference labels (in
/// first-seen order) in a single pass over the body's Markdown events.
pub fn extract_body(
    body: &str,
    source_concept_id: &str,
    engine: Option<&ScriptEngine>,
) -> BodyExtract {
    let mut program_parts: Vec<String> = Vec::new();
    let mut open_fence: Option<OpenFence> = None;
    let mut links = Vec::new();
    let mut citations = Vec::new();
    let mut open_link: Option<(String, String)> = None;
    let mut images = 0usize;
    let mut footnote_labels = Vec::new();
    let mut seen_footnotes: HashSet<CowStr<'_>> = HashSet::new();

    for (event, range) in events(body) {
        match event {
            Event::Start(Tag::CodeBlock(CodeBlockKind::Fenced(info))) => {
                if let Some(target_engine) = engine {
                    let lang = fence_lang(&info);
                    if ScriptEngine::from_lang(lang).as_ref() == Some(target_engine) {
                        open_fence = OpenFence::new(lang, body, range.start);
                    }
                }
            }
            Event::End(TagEnd::CodeBlock) => {
                if let Some(fence) = open_fence.take() {
                    let finished = fence.finish(body, range.end);
                    if finished.closed && !finished.code.is_empty() {
                        program_parts.push(finished.code);
                    }
                }
            }
            Event::Start(Tag::Image { .. }) => images += 1,
            Event::End(TagEnd::Image) => images = images.saturating_sub(1),
            Event::Start(Tag::Link {
                link_type:
                    LinkType::Inline | LinkType::Reference | LinkType::Collapsed | LinkType::Shortcut,
                dest_url,
                ..
            }) if images == 0 => open_link = Some((dest_url.to_string(), String::new())),
            Event::Text(t) => {
                if let Some(fence) = &mut open_fence {
                    fence.code.push_str(&t);
                    fence.content_end = fence.content_end.max(range.end);
                }
                if let Some((_, text)) = &mut open_link {
                    text.push_str(&t);
                }
            }
            Event::Code(t) => {
                if let Some((_, text)) = &mut open_link {
                    text.push_str(&t);
                }
            }
            Event::SoftBreak | Event::HardBreak => {
                if let Some((_, text)) = &mut open_link {
                    text.push(' ');
                }
            }
            Event::End(TagEnd::Link) if images == 0 => {
                if let Some((target, text)) = open_link.take() {
                    classify_link(
                        target.trim(),
                        text.trim(),
                        source_concept_id,
                        &mut links,
                        &mut citations,
                    );
                }
            }
            Event::FootnoteReference(label) => {
                if seen_footnotes.insert(label.clone()) {
                    footnote_labels.push(label.into_string());
                }
            }
            _ => {}
        }
    }

    let program = if program_parts.is_empty() {
        None
    } else {
        Some(program_parts.join("\n\n"))
    };

    BodyExtract {
        program,
        links,
        citations,
        footnote_labels,
    }
}

/// The leading word-character language tag of a fenced code block's info string.
fn fence_lang(info: &str) -> &str {
    let word = info.split_whitespace().next().unwrap_or("");
    word.split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .next()
        .unwrap_or("")
}

/// Extracts internal concept links and external citations from a markdown body, resolving
/// internal targets relative to the source concept. Only `[text](target)` and
/// reference-style links are links (OKF §6.1): autolinks, images and anything in code
/// or raw HTML are not.
pub fn extract_links(body: &str, source_concept_id: &str) -> (Vec<OkfLink>, Vec<OkfCitation>) {
    let mut links = Vec::new();
    let mut citations = Vec::new();
    // The open link's target and the text read so far, and how many images enclose
    // the current event (a link in alt text is not a link).
    let mut open: Option<(String, String)> = None;
    let mut images = 0usize;

    for (event, _) in events(body) {
        match event {
            Event::Start(Tag::Image { .. }) => images += 1,
            Event::End(TagEnd::Image) => images = images.saturating_sub(1),
            Event::Start(Tag::Link {
                link_type:
                    LinkType::Inline | LinkType::Reference | LinkType::Collapsed | LinkType::Shortcut,
                dest_url,
                ..
            }) if images == 0 => open = Some((dest_url.to_string(), String::new())),
            Event::Text(t) | Event::Code(t) => {
                if let Some((_, text)) = &mut open {
                    text.push_str(&t);
                }
            }
            Event::SoftBreak | Event::HardBreak => {
                if let Some((_, text)) = &mut open {
                    text.push(' ');
                }
            }
            Event::End(TagEnd::Link) if images == 0 => {
                if let Some((target, text)) = open.take() {
                    classify_link(
                        target.trim(),
                        text.trim(),
                        source_concept_id,
                        &mut links,
                        &mut citations,
                    );
                }
            }
            _ => {}
        }
    }

    (links, citations)
}

/// Records one link: an `http(s)` target is a citation, a `.md` target that resolves
/// inside the bundle a concept link, anything else nothing.
fn classify_link(
    target: &str,
    text: &str,
    source_concept_id: &str,
    links: &mut Vec<OkfLink>,
    citations: &mut Vec<OkfCitation>,
) {
    if target.starts_with("http://") || target.starts_with("https://") {
        citations.push(OkfCitation {
            source_id: source_concept_id.to_string(),
            target: CitationTarget::External(target.to_string()),
            origin: CitationOrigin::BodyLink {
                link_text: text.to_string(),
            },
        });
    } else if (target.ends_with(".md") || target.contains(".md#") || target.contains(".md?"))
        && let Some(target_id) = resolve_relative_path(target, source_concept_id)
    {
        // A target that climbs out of the bundle is a tolerated broken link.
        links.push(OkfLink {
            source_id: source_concept_id.to_string(),
            target_id,
            link_text: text.to_string(),
        });
    }
}

/// A fenced code block: its language tag (the leading word characters of its info
/// string, empty when the fence is untagged), its body, both trimmed, and whether a closing fence
/// ends it (an unclosed fence runs to the end of the body).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeFence {
    pub lang: String,
    pub code: String,
    pub closed: bool,
}

/// Extracts every fenced code block (backtick or tilde) with its language tag, in
/// document order. Indented code blocks are not fences.
pub fn extract_code_fences(body: &str) -> Vec<CodeFence> {
    let mut fences = Vec::new();
    let mut open: Option<OpenFence> = None;
    for (event, range) in events(body) {
        match event {
            Event::Start(Tag::CodeBlock(CodeBlockKind::Fenced(info))) => {
                open = OpenFence::new(fence_lang(&info), body, range.start);
            }
            Event::Text(t) => {
                if let Some(fence) = &mut open {
                    fence.code.push_str(&t);
                    fence.content_end = fence.content_end.max(range.end);
                }
            }
            Event::End(TagEnd::CodeBlock) => {
                if let Some(fence) = open.take() {
                    fences.push(fence.finish(body, range.end));
                }
            }
            _ => {}
        }
    }
    fences
}

/// A fenced code block being read.
struct OpenFence {
    lang: String,
    code: String,
    /// The opening fence's character and run length.
    fence: (char, usize),
    /// The end of the content read so far: past the opening line, then past the last
    /// text the parser emitted.
    content_end: usize,
}

impl OpenFence {
    /// The fence whose opening line starts the block at `start`, or `None` when that
    /// line holds no fence run.
    fn new(lang: &str, body: &str, start: usize) -> Option<Self> {
        let block = &body[start..];
        let line_end = block.find(['\n', '\r']).unwrap_or(block.len());
        let first = &block[..line_end];
        let run_start = first.find(['`', '~'])?;
        let fence_char = first[run_start..].chars().next()?;
        let run = first[run_start..]
            .chars()
            .take_while(|&c| c == fence_char)
            .count();
        let after_line = match &block.as_bytes()[line_end..] {
            [b'\r', b'\n', ..] => line_end + 2,
            [_, ..] => line_end + 1,
            [] => line_end,
        };
        Some(Self {
            lang: lang.to_string(),
            code: String::new(),
            fence: (fence_char, run),
            content_end: start + after_line,
        })
    }

    /// The finished fence for a block ending at `end`. It is closed when the source
    /// the parser did not emit as content holds a closing run: the opening fence's
    /// character, at least as long as the opening run, alone on its line once the
    /// container prefix (spaces, tabs, `>`) and trailing whitespace are removed.
    fn finish(self, body: &str, end: usize) -> CodeFence {
        let (fence_char, run) = self.fence;
        let tail = body.get(self.content_end..end).unwrap_or("");
        let closed = tail.split(['\n', '\r']).any(|line| {
            let line = line.trim_start_matches([' ', '\t', '>']).trim_end();
            line.chars().count() >= run && line.chars().all(|c| c == fence_char)
        });
        CodeFence {
            lang: self.lang,
            code: self.code.trim().to_string(),
            closed,
        }
    }
}

/// Extracts a concept's executable program: the closed fenced code blocks whose
/// language resolves to `engine`, concatenated in document order (one program per
/// concept).
///
/// Fences in any other language — a *different* engine, or a non-executable
/// language like `python`/`sql`/`mermaid` — are treated as documentation and
/// skipped, which is what lets a concept interleave prose, illustrative snippets,
/// and its actual program. Blank fences are skipped too, and so is an unclosed
/// fence, so trailing prose never runs as code. Returns `None` when the concept
/// declares no engine, or declares one but has no non-blank closed matching fence.
pub fn extract_program(body: &str, engine: Option<&ScriptEngine>) -> Option<String> {
    let engine = engine?;
    let parts: Vec<String> = extract_code_fences(body)
        .into_iter()
        .filter(|f| f.closed && ScriptEngine::from_lang(&f.lang).as_ref() == Some(engine))
        .filter(|f| !f.code.is_empty())
        .map(|f| f.code)
        .collect();
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("\n\n"))
    }
}

/// Resolves a (possibly relative) markdown link target to a normalized concept ID,
/// relative to the source concept's directory, by [`resolve_path`] without its `.md`.
/// A target that names no path of this bundle resolves to `None`.
///
/// # Example
/// ```
/// use gecko_engine::okf::linker::resolve_relative_path;
///
/// assert_eq!(
///     resolve_relative_path("../tables/orders.md#schema", "datasets/users").as_deref(),
///     Some("tables/orders")
/// );
/// ```
pub fn resolve_relative_path(target: &str, source_concept_id: &str) -> Option<String> {
    let path = resolve_path(target, source_concept_id)?;
    Some(match path.strip_suffix(".md") {
        Some(id) => id.to_string(),
        None => path,
    })
}

/// The bundle-relative path that a link target or path field value in the file of
/// `source_concept_id` names (OKF §6), with its extension. A `#fragment` and then a
/// `?query` are stripped, and each `/`-separated segment is percent-decoded. A leading
/// `/` resolves from the bundle root, anything else from the file's directory.
///
/// It is `None` for a value with a URI scheme, an invalid escape, a segment that
/// decodes to `/`, NUL or invalid UTF-8, and a path that climbs above the root.
pub fn resolve_path(value: &str, source_concept_id: &str) -> Option<String> {
    if has_uri_scheme(value) {
        return None;
    }
    let path = value.split('#').next().unwrap_or(value);
    let path = path.split('?').next().unwrap_or(path);

    // Concept IDs are plain bundle-relative paths: the source directory is everything
    // before the last `/`.
    let mut parts: Vec<String> = Vec::new();
    if !path.starts_with('/')
        && let Some((dir, _)) = source_concept_id.rsplit_once('/')
    {
        parts.extend(dir.split('/').map(str::to_string));
    }
    for raw in path.split('/') {
        let segment = decode_segment(raw)?;
        match segment.as_str() {
            "." | "" => {}
            ".." => {
                parts.pop()?;
            }
            _ => parts.push(segment),
        }
    }
    Some(parts.join("/"))
}

/// One path segment with its `%XX` escapes decoded, or `None` when an escape is
/// invalid or the result is not UTF-8 or holds a `/` or NUL.
fn decode_segment(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = bytes.get(i + 1..i + 3)?;
            let hex = std::str::from_utf8(hex).ok()?;
            if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    let decoded = String::from_utf8(out).ok()?;
    (!decoded.contains(['/', '\0'])).then_some(decoded)
}

/// Each distinct footnote reference label (`[^label]`) of a Markdown body, in the order
/// first seen, defined or not. References in code or raw HTML are not read, nor is the
/// label that opens a `[^label]:` definition; a reference in a definition's text is.
pub fn footnote_labels(body: &str) -> Vec<String> {
    let mut labels: Vec<String> = Vec::new();
    let mut seen: HashSet<CowStr<'_>> = HashSet::new();
    for (event, _) in events(body) {
        if let Event::FootnoteReference(label) = event
            && seen.insert(label.clone())
        {
            labels.push(label.into_string());
        }
    }
    labels
}

/// Whether a link target or path field value is an absolute URL (OKF §6, rule 1).
pub(crate) fn has_uri_scheme(value: &str) -> bool {
    value.split_once(':').is_some_and(|(scheme, _)| {
        scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fences(body: &str) -> Vec<(String, String)> {
        extract_code_fences(body)
            .into_iter()
            .map(|f| (f.lang, f.code))
            .collect()
    }

    fn pair(lang: &str, code: &str) -> (String, String) {
        (lang.to_string(), code.to_string())
    }

    #[test]
    fn extract_program_skips_a_blank_matching_fence() {
        assert_eq!(
            extract_program(
                "```js\n\n```\n\n```js\nconsole.log(1)\n```\n",
                Some(&ScriptEngine::QuickJs)
            )
            .as_deref(),
            Some("console.log(1)")
        );
    }

    #[test]
    fn a_zero_line_fence_does_not_swallow_the_next() {
        assert_eq!(
            fences("```js\n```\n\n```js\nconsole.log(1)\n```\n"),
            [pair("js", ""), pair("js", "console.log(1)")]
        );
    }

    #[test]
    fn a_fence_line_with_an_info_string_does_not_close_a_fence() {
        // A closing fence carries no info string, so a second opener is body text.
        assert_eq!(
            fences("```js\n```js\nx()\n```\n"),
            [pair("js", "```js\nx()")]
        );
    }

    #[test]
    fn a_lone_zero_line_fence_is_an_empty_fence() {
        assert_eq!(fences("```js\n```\n"), [pair("js", "")]);
    }

    #[test]
    fn test_resolve_relative_path_basic() {
        assert_eq!(
            resolve_relative_path("../tables/orders.md#schema", "datasets/users"),
            Some("tables/orders".to_string())
        );
    }

    #[test]
    fn test_resolve_relative_path_same_dir() {
        assert_eq!(
            resolve_relative_path("sibling.md", "datasets/users"),
            Some("datasets/sibling".to_string())
        );
    }

    #[test]
    fn test_resolve_relative_path_from_root() {
        assert_eq!(
            resolve_relative_path("sub/thing.md", "root_concept"),
            Some("sub/thing".to_string())
        );
    }

    #[test]
    fn test_resolve_relative_path_with_query() {
        assert_eq!(
            resolve_relative_path("other.md?version=2", "a/b"),
            Some("a/other".to_string())
        );
    }

    #[test]
    fn test_extract_links_mixed() {
        let body = r#"See [Orders](../tables/orders.md) for details.
Also check [Google](https://google.com) and ![image](pic.png).
And [Config](config.md#section)."#;

        let (links, citations) = extract_links(body, "datasets/users");

        assert_eq!(links.len(), 2);
        assert_eq!(links[0].target_id, "tables/orders");
        assert_eq!(links[0].link_text, "Orders");
        assert_eq!(links[1].target_id, "datasets/config");
        assert_eq!(links[1].link_text, "Config");

        assert_eq!(citations.len(), 1);
        assert_eq!(
            citations[0].target,
            CitationTarget::External("https://google.com".into())
        );
        assert_eq!(
            citations[0].origin,
            CitationOrigin::BodyLink {
                link_text: "Google".into()
            }
        );
    }

    #[test]
    fn test_extract_links_excludes_images() {
        let body = "![alt](image.md)\n[real](link.md)";
        let (links, _) = extract_links(body, "root");
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].link_text, "real");
    }

    #[test]
    fn adjacent_links_both_extracted() {
        // Regression test: two links with no separating character between them must
        // both be extracted, not have the second one swallowed by the first match.
        let (links, _) = extract_links("[a](a.md)[c](c.md)", "root");
        assert_eq!(links.len(), 2);
        assert_eq!(links[0].target_id, "a");
        assert_eq!(links[1].target_id, "c");

        // Image links are still skipped even when adjacent to a real link.
        let (links, _) = extract_links("![img](x.md)[real](y.md)", "root");
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].target_id, "y");
    }

    #[test]
    fn test_extract_code_fences() {
        let body =
            "Some text\n```python\ndef foo():\n    pass\n```\nMore text\n```sql\nSELECT 1;\n```\n";
        let fences = extract_code_fences(body);
        assert_eq!(fences.len(), 2);
        assert_eq!(fences[0].lang, "python");
        assert!(fences[0].code.contains("def foo()"));
        assert_eq!(fences[1].lang, "sql");
        assert!(fences[1].code.contains("SELECT 1"));
    }

    #[test]
    fn test_extract_code_fences_empty() {
        assert!(extract_code_fences("No code blocks here.").is_empty());
    }

    #[test]
    fn test_extract_code_fences_untagged() {
        let fences = extract_code_fences("```\nplain\n```\n");
        assert_eq!(fences.len(), 1);
        assert_eq!(fences[0].lang, "");
        assert_eq!(fences[0].code, "plain");
    }

    #[test]
    fn test_extract_program_matches_engine_only() {
        // Only the js fence resolves to quickjs; the python fence is documentation.
        let body = "Intro.\n```python\nprint('doc only')\n```\nCode:\n```js\nconst a = 1;\n```\n";
        let program = extract_program(body, Some(&ScriptEngine::QuickJs)).unwrap();
        assert!(program.contains("const a = 1;"));
        assert!(!program.contains("doc only"));
    }

    #[test]
    fn test_extract_program_concatenates_in_document_order() {
        let body = "```js\nconst a = 1;\n```\nprose\n```javascript\nconst b = a + 1;\n```\n";
        let program = extract_program(body, Some(&ScriptEngine::QuickJs)).unwrap();
        assert_eq!(program, "const a = 1;\n\nconst b = a + 1;");
    }

    #[test]
    fn test_extract_program_none_without_engine() {
        assert!(extract_program("```js\nconst a = 1;\n```\n", None).is_none());
    }

    #[test]
    fn test_extract_program_none_when_no_fence_matches() {
        // Engine declared, but the only fence is a different (non-executable) language.
        assert!(
            extract_program("```python\nprint(1)\n```\n", Some(&ScriptEngine::QuickJs)).is_none()
        );
    }

    #[test]
    fn test_resolve_relative_path_absolute() {
        // OKF absolute links (leading `/`) are bundle-root-relative.
        assert_eq!(
            resolve_relative_path("/tables/orders.md", "datasets/users"),
            Some("tables/orders".to_string())
        );
    }

    #[test]
    fn test_resolve_relative_path_nested_source() {
        assert_eq!(
            resolve_relative_path("../orders.md", "a/b/users"),
            Some("a/orders".to_string())
        );
    }

    #[test]
    fn a_link_climbing_above_the_bundle_root_resolves_to_nothing() {
        assert_eq!(resolve_relative_path("../../docs/x.md", "okf/page"), None);
        assert_eq!(resolve_relative_path("../x.md", "root_concept"), None);
        assert_eq!(resolve_relative_path("/../x.md", "okf/page"), None);
    }

    #[test]
    fn a_link_that_climbs_and_returns_inside_the_root_resolves() {
        assert_eq!(
            resolve_relative_path("../a/../b.md", "okf/page"),
            Some("b".to_string())
        );
    }

    #[test]
    fn percent_encoded_segments_decode() {
        assert_eq!(
            resolve_relative_path("my%20concept.md", "a/b"),
            Some("a/my concept".to_string())
        );
    }

    #[test]
    fn an_encoded_slash_or_nul_resolves_to_nothing() {
        assert_eq!(resolve_relative_path("a%2Fb.md", "c"), None);
        assert_eq!(resolve_relative_path("a%2fb.md", "c"), None);
        assert_eq!(resolve_relative_path("a%00b.md", "c"), None);
    }

    #[test]
    fn a_bad_escape_resolves_to_nothing() {
        for value in ["a%zz.md", "a%.md", "a%2.md"] {
            assert_eq!(resolve_relative_path(value, "c"), None, "{value}");
        }
    }

    #[test]
    fn a_truncated_or_non_ascii_escape_resolves_to_nothing() {
        for value in ["x.md%", "x.md%2", "a%\u{e9}.md", "%FF.md"] {
            assert_eq!(resolve_path(value, "c"), None, "{value}");
        }
    }

    #[test]
    fn a_link_with_a_uri_scheme_is_not_a_concept_link() {
        let (links, _) = extract_links("[x](v2:new.md)", "c");
        assert!(links.is_empty(), "{links:?}");
    }

    #[test]
    fn an_encoded_climb_cannot_leave_the_root() {
        assert_eq!(resolve_relative_path("..%2F..%2Fx.md", "a/b"), None);
        assert_eq!(
            resolve_relative_path("%2E%2E/x.md", "a/b"),
            Some("x".to_string())
        );
    }

    #[test]
    fn extract_links_decodes_targets() {
        let (links, _) = extract_links("[x](my%20concept.md)", "c");
        let targets: Vec<_> = links.iter().map(|l| l.target_id.as_str()).collect();
        assert_eq!(targets, ["my concept"]);
    }

    #[test]
    fn footnote_labels_are_read_in_order_once() {
        let body = "One.[^b] Two.[^a] Again.[^b]\n\n[^a]: First.\n[^b]: Second.\n";
        assert_eq!(footnote_labels(body), ["b", "a"]);
    }

    #[test]
    fn non_ascii_text_is_scanned_without_panicking() {
        let body = "Caf\u{e9}\u{2026} `\u{e9}` [^\u{e9}t\u{e9}] \u{2026}[^a]\n";
        assert_eq!(footnote_labels(body), ["\u{e9}t\u{e9}", "a"]);
    }

    #[test]
    fn indented_code_is_skipped_but_a_list_paragraph_is_read() {
        // A tab-indented line after a list item continues the item (CommonMark), so its
        // reference is read; code indented past the item's content is skipped.
        let body = "Para.[^a]\n\n    let re = \"[^a-z]\";\n\n- item\n\n      ```\n      [^b-c]\n      ```\n\tx[^tab]\n";
        assert_eq!(footnote_labels(body), ["a", "tab"]);
    }

    #[test]
    fn a_one_line_backtick_span_does_not_open_a_fence() {
        let body = "```x``` and [^typo]\nLater.[^b]\n";
        assert_eq!(footnote_labels(body), ["typo", "b"]);
    }

    #[test]
    fn labels_in_code_are_skipped() {
        let body = "```md\n[^fence]\n```\n~~~\n[^tilde]\n~~~\n\
                    Inline `[^one]` and ``a [^two] b`` but [^real].\n";
        assert_eq!(footnote_labels(body), ["real"]);
    }

    #[test]
    fn definition_lines_are_skipped() {
        let body = "Text.\n\n[^a]: See also [^b].\n   [^c]: Indented.\n";
        assert_eq!(footnote_labels(body), ["b"]);
    }

    #[test]
    fn an_unclosed_fence_hides_the_rest() {
        let body = "Before.[^a]\n````\n[^b]\n```\n[^c]\n";
        assert_eq!(footnote_labels(body), ["a"]);
    }

    fn link_targets(body: &str) -> Vec<String> {
        extract_links(body, "root")
            .0
            .into_iter()
            .map(|l| l.target_id)
            .collect()
    }

    #[test]
    fn a_fence_line_with_trailing_text_does_not_close_a_fence() {
        assert_eq!(
            fences("```js\nfoo\n```bar\nbaz\n```\n"),
            [pair("js", "foo\n```bar\nbaz")]
        );
    }

    #[test]
    fn links_in_code_are_not_links() {
        let body =
            "`[span](a.md)`\n\n```\n[block](b.md)\n```\n\n    [indented](c.md)\n\n[real](d.md)\n";
        assert_eq!(link_targets(body), ["d"]);
    }

    #[test]
    fn a_link_with_a_title_resolves() {
        assert_eq!(link_targets("[a](a.md \"A title\")"), ["a"]);
    }

    #[test]
    fn reference_style_links_are_links() {
        let body = "[full][r] and [r][] and [r]\n\n[r]: target.md\n";
        assert_eq!(link_targets(body), ["target", "target", "target"]);
    }

    #[test]
    fn autolinks_are_not_citations() {
        let (_, citations) = extract_links("<https://example.com> and [x](https://a.b)", "root");
        let targets: Vec<_> = citations.iter().map(|c| c.target.clone()).collect();
        assert_eq!(targets, [CitationTarget::External("https://a.b".into())]);
    }

    #[test]
    fn an_image_inside_a_link_keeps_the_link() {
        let (links, _) = extract_links("[![badge](b.png) docs](y.md)", "root");
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].target_id, "y");
        assert_eq!(links[0].link_text, "badge docs");
    }

    #[test]
    fn a_line_break_in_link_text_is_a_space() {
        let (links, _) = extract_links("[two\nlines](t.md)", "root");
        assert_eq!(links[0].link_text, "two lines");
    }

    #[test]
    fn an_unencoded_space_in_a_target_is_not_a_link() {
        assert!(link_targets("[a](my file.md)").is_empty());
        assert_eq!(link_targets("[a](my%20file.md)"), ["my file"]);
    }

    #[test]
    fn markdown_inside_a_raw_html_block_is_not_read() {
        let body = "<details>\ntext [l](h.md) [^n]\n</details>\n\n[out](o.md)\n";
        assert_eq!(link_targets(body), ["o"]);
        assert!(footnote_labels(body).is_empty());
    }

    #[test]
    fn tilde_fences_are_fences() {
        assert_eq!(fences("~~~js title=x\nq()\n~~~\n"), [pair("js", "q()")]);
    }

    #[test]
    fn an_unclosed_fence_is_not_a_program() {
        let body = "```js\nconsole.log(1)\nand then prose\n";
        assert!(extract_program(body, Some(&ScriptEngine::QuickJs)).is_none());
        assert_eq!(
            extract_program(
                "```js\nx()\n```\n```js\ny()\n",
                Some(&ScriptEngine::QuickJs)
            )
            .as_deref(),
            Some("x()")
        );
    }

    #[test]
    fn a_fence_ending_in_content_is_unclosed() {
        let js = Some(&ScriptEngine::QuickJs);
        for body in [
            "````js\ncode()\n```",             // shorter than the opener
            "````js\ncode()\n```\nprose\n```", // shorter, then prose
            "```js\ncode()\n    ```",          // indented four: content
            "~~~js\ncode()\n> ~~~",            // `>` is content here
            "```js\ncode()\n```\t\n",          // not a closer to the parser
            "> ```js\n> code()\nprose\n",      // cut off by its container
        ] {
            assert_eq!(extract_program(body, js), None, "{body:?}");
        }
    }

    #[test]
    fn a_closed_fence_is_a_program() {
        let js = Some(&ScriptEngine::QuickJs);
        for (body, code) in [
            ("```js\ncode()\n````\n", "code()"),
            ("- ```js\n  code()\n  ```\n", "code()"),
            ("> ```js\n> code()\n> ```\n", "code()"),
            ("```js\r\ncode()\r\n```\r\n", "code()"),
            ("```js\ncode()\n```", "code()"),
            // The last content line looks like a closer, but the real closer follows.
            ("```js\ncode()\n    ```\n```\n", "code()\n    ```"),
            ("```js\ncode()\n> ```\n```\n", "code()\n> ```"),
            ("```js\ncode()\n```\t\n```\n", "code()\n```"),
            ("````js\ncode()\n```\n````\n", "code()\n```"),
        ] {
            assert_eq!(extract_program(body, js).as_deref(), Some(code), "{body:?}");
        }
        assert!(extract_code_fences("```js\n```\n")[0].closed);
        // pulldown-cmark ends no fence opener at a bare `\r`: the opener is paragraph text.
        assert!(extract_program("```js\rcode()\r```\r", js).is_none());
    }

    #[test]
    fn the_language_is_the_word_prefix_of_the_info_string() {
        assert_eq!(fences("```js{1}\nx\n```\n")[0].0, "js");
        assert_eq!(fences("```js,ignore\nx\n```\n")[0].0, "js");
        assert_eq!(fences("```c++\nx\n```\n")[0].0, "c");
    }

    #[test]
    fn a_link_inside_image_alt_text_is_not_a_link() {
        assert!(link_targets("![a [b](y.md)](i.png)").is_empty());
    }

    #[test]
    fn an_undefined_footnote_reference_is_still_read() {
        assert_eq!(footnote_labels("Claim.[^nodef]\n"), ["nodef"]);
    }

    #[test]
    fn footnotes_in_tables_and_lists_are_read() {
        let body = "| a | b |\n|---|---|\n| x[^t] | y |\n\n- item[^l]\n";
        assert_eq!(footnote_labels(body), ["t", "l"]);
    }

    #[test]
    fn a_link_escaping_the_bundle_is_not_a_link() {
        let (links, _) = extract_links("[out](../../docs/x.md) [in](../b.md)", "okf/page");
        let targets: Vec<_> = links.iter().map(|l| l.target_id.as_str()).collect();
        assert_eq!(targets, ["b"]);
    }

    #[test]
    fn extract_body_agrees_with_individual_extractors() {
        let body = "See [Orders](../tables/orders.md) and [Docs](https://example.com).[^b][^a][^b]\n\
                    ![alt [ignored](x.md)](img.png)\n\
                    ```python\nprint('doc')\n```\n\
                    ```js\nconst a = 1;\n```\n\
                    Inline `[^skip]` and [sibling](sibling.md).\n\
                    ```javascript\nconst b = a + 1;\n```\n";
        let engine = Some(&ScriptEngine::QuickJs);
        let got = extract_body(body, "datasets/users", engine);
        assert_eq!(got.program, extract_program(body, engine));
        let (links, citations) = extract_links(body, "datasets/users");
        assert_eq!(got.links, links);
        assert_eq!(got.citations, citations);
        assert_eq!(got.footnote_labels, footnote_labels(body));

        let no_engine = extract_body(body, "datasets/users", None);
        assert_eq!(no_engine.program, None);
        assert_eq!(no_engine.links, links);
        assert_eq!(no_engine.citations, citations);
        assert_eq!(no_engine.footnote_labels, footnote_labels(body));
    }
}

#[cfg(test)]
mod prop_tests {
    use super::*;
    use proptest::prelude::*;

    /// `ALPHA *(ALPHA / DIGIT / "+" / "-" / ".")` before the value's first `:`.
    fn reference_scheme(value: &str) -> bool {
        let Some(colon) = value.find(':') else {
            return false;
        };
        let scheme = &value.as_bytes()[..colon];
        !scheme.is_empty()
            && scheme[0].is_ascii_alphabetic()
            && scheme
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(b))
    }

    /// `%XX`-decodes `seg`; `None` for a bad escape, a non-UTF-8 result, or one
    /// holding `/` or NUL.
    fn reference_decode(seg: &str) -> Option<String> {
        let mut out = Vec::new();
        let mut rest = seg.as_bytes();
        while let Some((&b, tail)) = rest.split_first() {
            if b == b'%' {
                let hex = std::str::from_utf8(tail.get(..2)?).ok()?;
                if !hex.chars().all(|c| c.is_ascii_hexdigit()) {
                    return None;
                }
                out.push(u8::from_str_radix(hex, 16).ok()?);
                rest = &tail[2..];
            } else {
                out.push(b);
                rest = tail;
            }
        }
        let s = String::from_utf8(out).ok()?;
        (!s.contains('/') && !s.contains('\0')).then_some(s)
    }

    /// The bundle-relative path `value` names from the file of `source`, written from
    /// `resolve_path`'s stated rules.
    fn reference_resolve(value: &str, source: &str) -> Option<String> {
        if reference_scheme(value) {
            return None;
        }
        let path = match value.find('#') {
            Some(i) => &value[..i],
            None => value,
        };
        let path = match path.find('?') {
            Some(i) => &path[..i],
            None => path,
        };
        let mut stack: Vec<String> = Vec::new();
        if !path.starts_with('/') {
            let dir: Vec<&str> = source.split('/').collect();
            stack.extend(dir[..dir.len() - 1].iter().map(|s| s.to_string()));
        }
        for raw in path.split('/') {
            match reference_decode(raw)?.as_str() {
                "" | "." => {}
                ".." => {
                    stack.pop()?;
                }
                seg => stack.push(seg.to_string()),
            }
        }
        Some(stack.join("/"))
    }

    fn source() -> impl Strategy<Value = String> {
        proptest::collection::vec("[a-z]{1,3}", 1..=4).prop_map(|s| s.join("/"))
    }

    fn value() -> impl Strategy<Value = String> {
        let segment = proptest::sample::select(vec![
            "a", "b", ".", "..", "", "%2E", "%2E%2E", "%2F", "%2e", "%2e%2e", "%2f", "%00", "%ZZ",
            "%C3%A9", "%FF", "%2", "y:z",
        ]);
        (
            proptest::sample::select(vec!["", "/", "http:", "a+b.c-d:", "1a:", ":"]),
            proptest::collection::vec(segment, 0..=5),
            proptest::sample::select(vec!["", "#frag", "#b:c", "?q", "?q:1", "?q#f"]),
        )
            .prop_map(|(head, segs, tail)| format!("{head}{}{tail}", segs.join("/")))
    }

    proptest! {
        #![proptest_config(crate::prop::prop_config(256))]

        #[test]
        fn resolve_path_agrees_with_the_reference(value in value(), source in source()) {
            prop_assert_eq!(resolve_path(&value, &source), reference_resolve(&value, &source));
        }

        #[test]
        fn resolved_paths_are_normal(value in value(), source in source()) {
            if let Some(p) = resolve_path(&value, &source) {
                prop_assert!(!p.starts_with('/'), "{}", p);
                if !p.is_empty() {
                    for seg in p.split('/') {
                        prop_assert!(!matches!(seg, "" | "." | ".."), "{}", p);
                    }
                }
            }
        }
    }

    #[test]
    fn resolve_path_fixed_cases() {
        assert_eq!(resolve_path("%2E%2E/x", "a/b").as_deref(), Some("x"));
        assert_eq!(resolve_path("", "a/b").as_deref(), Some("a"));
        assert_eq!(resolve_path("#frag", "a/b").as_deref(), Some("a"));
        assert_eq!(resolve_path("", "b").as_deref(), Some(""));
        assert_eq!(resolve_path("a#b:c", "d/e").as_deref(), Some("d/a"));
        assert_eq!(resolve_path("x/y:z", "d/e").as_deref(), Some("d/x/y:z"));
        assert_eq!(resolve_path("a:b", "d/e"), None);
        assert_eq!(resolve_path("a+b.c-d:x", "d/e"), None);
    }
}
