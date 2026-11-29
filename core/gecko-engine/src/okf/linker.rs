//! Link and code block extraction from markdown bodies.
//!
//! Extracts markdown links and code fences from concept bodies, and resolves relative
//! link paths to concept IDs.

use regex::Regex;
use std::sync::LazyLock;

use super::types::{CitationOrigin, CitationTarget, OkfCitation, OkfLink, ScriptEngine};

/// Matches markdown links `[text](target)`. Group 1 captures an optional leading `!`
/// (marking an image link), group 2 the link text, group 3 the target.
static LINK_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(!?)\[([^\]]+)\]\(([^)]+)\)").unwrap());

/// Matches fenced code blocks, capturing the info-string language tag (group 1)
/// and the block body (group 2). A fence with no line inside is tried first, and
/// only a bare closing line ends it, so a fence line carrying an info string is
/// body text; the body is then absent. Extra info-string tokens after the language
/// are ignored; an untagged fence yields an empty language.
static CODE_BLOCK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"```(\w*)[^\n]*\n(?:```[ \t\r]*(?:\n|\z)|([\s\S]*?)\n```)").unwrap()
});

/// Extracts internal concept links and external citations from a markdown body, resolving
/// internal targets relative to the source concept.
pub fn extract_links(body: &str, source_concept_id: &str) -> (Vec<OkfLink>, Vec<OkfCitation>) {
    let mut links = Vec::new();
    let mut citations = Vec::new();

    for cap in LINK_RE.captures_iter(body) {
        if &cap[1] == "!" {
            continue; // image link, not a markdown link
        }
        let text = cap[2].trim();
        let target = cap[3].trim();

        if target.starts_with("http://") || target.starts_with("https://") {
            // External citation
            citations.push(OkfCitation {
                source_id: source_concept_id.to_string(),
                target: CitationTarget::External(target.to_string()),
                origin: CitationOrigin::BodyLink {
                    link_text: text.to_string(),
                },
            });
        } else if target.ends_with(".md") || target.contains(".md#") || target.contains(".md?") {
            // Internal concept link
            let Some(target_id) = resolve_relative_path(target, source_concept_id) else {
                continue; // climbs out of the bundle: a tolerated broken link
            };
            links.push(OkfLink {
                source_id: source_concept_id.to_string(),
                target_id,
                link_text: text.to_string(),
            });
        }
    }

    (links, citations)
}

/// A fenced code block: its language tag (empty when the fence is untagged) and
/// its body, both trimmed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeFence {
    pub lang: String,
    pub code: String,
}

/// Extracts every fenced code block with its language tag, in document order.
pub fn extract_code_fences(body: &str) -> Vec<CodeFence> {
    CODE_BLOCK_RE
        .captures_iter(body)
        .map(|cap| CodeFence {
            lang: cap[1].trim().to_string(),
            code: cap.get(2).map_or("", |m| m.as_str()).trim().to_string(),
        })
        .collect()
}

/// Extracts a concept's executable program: the fenced code blocks whose language
/// resolves to `engine`, concatenated in document order (one program per concept).
///
/// Fences in any other language — a *different* engine, or a non-executable
/// language like `python`/`sql`/`mermaid` — are treated as documentation and
/// skipped, which is what lets a concept interleave prose, illustrative snippets,
/// and its actual program. Blank fences are skipped too. Returns `None` when the
/// concept declares no engine, or declares one but has no non-blank matching fence.
pub fn extract_program(body: &str, engine: Option<&ScriptEngine>) -> Option<String> {
    let engine = engine?;
    let parts: Vec<String> = extract_code_fences(body)
        .into_iter()
        .filter(|f| ScriptEngine::from_lang(&f.lang).as_ref() == Some(engine))
        .filter(|f| !f.code.trim().is_empty())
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
/// first seen. It skips fenced code (three or more backticks or tildes, closed by a
/// fence of the same character at least as long; an unclosed fence runs to the end),
/// lines indented four columns or more, code spans within a line, and the label that
/// opens a `[^label]:` definition line.
/// A reference in a definition's text is still read.
pub fn footnote_labels(body: &str) -> Vec<String> {
    let mut labels: Vec<String> = Vec::new();
    let mut fence: Option<(char, usize)> = None;
    for line in body.lines() {
        // A line indented four columns or more (a tab reaching the next multiple of
        // four) is an indented code block, or code nested under a list item: skipped.
        let indent = line
            .chars()
            .take_while(|c| matches!(c, ' ' | '\t'))
            .fold(
                0,
                |col, c| if c == '\t' { col / 4 * 4 + 4 } else { col + 1 },
            );
        if indent > 3 {
            continue;
        }
        let trimmed = line.trim_start_matches([' ', '\t']);
        let run = |c: char| trimmed.chars().take_while(|&x| x == c).count();
        // A backtick fence's info string holds no backtick (CommonMark), so a one-line
        // ```` ```code``` ```` span opens nothing.
        let opener = ['`', '~']
            .into_iter()
            .map(|c| (c, run(c)))
            .find(|&(c, n)| n >= 3 && (c == '~' || !trimmed[n..].contains('`')));
        match (fence, opener) {
            (None, Some(open)) => {
                fence = Some(open);
                continue;
            }
            (Some((c, n)), Some((oc, on)))
                if c == oc && on >= n && trimmed[on..].trim().is_empty() =>
            {
                fence = None;
                continue;
            }
            (Some(_), _) => continue,
            (None, None) => {}
        }
        let text = match trimmed.strip_prefix("[^") {
            Some(rest) => match rest.find("]:") {
                Some(end) if is_label(&rest[..end]) => &rest[end + 2..],
                _ => line,
            },
            None => line,
        };
        for label in references(text) {
            if !labels.iter().any(|l| l == label) {
                labels.push(label.to_string());
            }
        }
    }
    labels
}

/// Whether `s` can be a footnote label: non-empty, without whitespace or brackets.
fn is_label(s: &str) -> bool {
    !s.is_empty() && !s.contains(|c: char| c.is_whitespace() || c == '[' || c == ']')
}

/// The `[^label]` references of one line outside its code spans.
fn references(line: &str) -> Vec<&str> {
    let bytes = line.as_bytes();
    let mut found = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'`' {
            let n = bytes[i..].iter().take_while(|&&b| b == b'`').count();
            let after = i + n;
            // A code span closes at the next run of exactly `n` backticks.
            let mut j = after;
            let mut close = None;
            while j < bytes.len() {
                if bytes[j] == b'`' {
                    let m = bytes[j..].iter().take_while(|&&b| b == b'`').count();
                    if m == n {
                        close = Some(j + m);
                        break;
                    }
                    j += m;
                } else {
                    j += 1;
                }
            }
            i = close.unwrap_or(after);
            continue;
        }
        // `[`, `^` and `]` are ASCII, so these byte offsets are char boundaries.
        if bytes[i..].starts_with(b"[^")
            && let Some(end) = bytes[i + 2..].iter().position(|&b| b == b']')
        {
            let label = &line[i + 2..i + 2 + end];
            if is_label(label) {
                found.push(label);
                i += 3 + end;
                continue;
            }
        }
        i += 1;
    }
    found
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
    fn indented_lines_are_code_and_skipped() {
        let body = "Para.[^a]\n\n    let re = \"[^a-z]\";\n\n- item\n\n      ```\n      [^b-c]\n      ```\n\tx[^tab]\n";
        assert_eq!(footnote_labels(body), ["a"]);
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

    #[test]
    fn a_link_escaping_the_bundle_is_not_a_link() {
        let (links, _) = extract_links("[out](../../docs/x.md) [in](../b.md)", "okf/page");
        let targets: Vec<_> = links.iter().map(|l| l.target_id.as_str()).collect();
        assert_eq!(targets, ["b"]);
    }
}
