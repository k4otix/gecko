//! The STIX catalog: a searchable, paged list of the synced STIX objects.
//!
//! One slim scan per selected kind reads each object's identity and liveness; the
//! filter, the sort key and the page cut run in Rust. Only the page's objects are
//! then read in full, so a large bundle costs one wide scan, not one wide fetch.

use std::collections::{BTreeMap, BTreeSet};

use chrono::NaiveDateTime;
use gecko_extension_api::{DateTime, GraphReader};
use serde_json::Value;

use super::matrix::stored_stix_if_any;
use super::request::{MAX_NAME_CHARS, MAX_OTHER_NAMES};
use super::telemetry::strings;
use super::{
    CatalogFilter, CatalogKey, CatalogPage, CatalogRequest, DetectError, StixKind, StixRow, field,
    opt_str, read, read_rows, try_join_all,
};

/// The longest `attack_key`, in bytes.
const MAX_ATTACK_KEY: usize = 64;

/// The longest `title_key`, in bytes.
const MAX_TITLE_KEY: usize = 256;

/// The STIX objects `req` selects: the page after `req.after`, the match count, and
/// the last row's key when more rows follow.
pub async fn stix_catalog(
    graph: &dyn GraphReader,
    req: &CatalogRequest,
) -> Result<CatalogPage, DetectError> {
    let matches = matching(graph, &req.filter).await?;
    let total = matches.len() as u64;
    let mut rest = matches
        .into_iter()
        .filter(|(key, _)| req.after.as_ref().is_none_or(|after| key > after));
    let page: Vec<(CatalogKey, StixRow)> = rest.by_ref().take(req.limit.get()).collect();
    let more = rest.next().is_some();
    let last = more
        .then(|| page.last().map(|(key, _)| key.clone()))
        .flatten();

    let mut rows: Vec<StixRow> = page.into_iter().map(|(_, row)| row).collect();
    enrich(graph, &mut rows).await?;
    Ok(CatalogPage { total, rows, last })
}

/// Every object of `kinds` with all its other names, before [`enrich`].
pub(super) async fn scan(
    graph: &dyn GraphReader,
    kinds: &BTreeSet<StixKind>,
) -> Result<Vec<(StixRow, Vec<String>)>, DetectError> {
    let futures: Vec<_> = kinds
        .iter()
        .copied()
        .map(|kind| async move {
            let rows = read(graph, &scan_query(kind, false), &[], &[]).await?;
            Ok::<_, DetectError>((kind, rows))
        })
        .collect();
    let per_kind = try_join_all(futures).await?;
    let mut scanned = Vec::new();
    let mut badly_named = Vec::new();
    for (kind, rows) in per_kind {
        for row in &rows {
            let (row, names) = scan_row(kind, row)?;
            if names.skipped {
                badly_named.push(row.concept_id.clone());
            }
            scanned.push((row, names.all));
        }
    }
    if let Some(first) = badly_named.first() {
        tracing::warn!(
            objects = badly_named.len(),
            first = %first,
            "skipped other names that are not text"
        );
    }
    Ok(scanned)
}

/// Every object `filter` selects, in order, before [`enrich`].
async fn matching(
    graph: &dyn GraphReader,
    filter: &CatalogFilter,
) -> Result<Vec<(CatalogKey, StixRow)>, DetectError> {
    let need_tactics = filter.tactic.is_some() && filter.kinds.contains(&StixKind::AttackPattern);
    let (scanned, technique_tactics) = tokio::try_join!(scan(graph, &filter.kinds), async {
        if need_tactics {
            technique_tactics(graph).await.map(Some)
        } else {
            Ok(None)
        }
    },)?;

    let q = filter.q.as_deref();
    let mut matches: Vec<(CatalogKey, StixRow)> = scanned
        .into_iter()
        .filter(|(row, _)| filter.include_retired || row.live)
        .filter(|(row, _)| {
            filter.platform.as_ref().is_none_or(|p| {
                row.kind.owns_platform() && row.platforms.iter().any(|v| v.to_lowercase() == *p)
            })
        })
        .filter(|(row, _)| {
            filter.tactic.as_ref().is_none_or(|t| {
                row.kind == StixKind::AttackPattern
                    && technique_tactics
                        .as_ref()
                        .and_then(|m| m.get(&row.concept_id))
                        .is_some_and(|ids| ids.contains(t))
            })
        })
        .filter_map(|(mut row, names)| {
            if let Some(q) = q
                && !matches_q(&row, q, filter.include_retired)
            {
                let name = names.iter().find(|n| n.to_lowercase().contains(q))?;
                row.matched_name = Some(cut_chars(name, MAX_NAME_CHARS));
            }
            Some((key_of(&row, &names, q, filter.include_retired), row))
        })
        .collect();
    matches.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(matches)
}

/// The object of `kind` with the concept id `id`, in full.
pub(super) async fn object(
    graph: &dyn GraphReader,
    kind: StixKind,
    id: &str,
) -> Result<StixRow, DetectError> {
    let rows = read(graph, &scan_query(kind, true), &["id"], &[id]).await?;
    let row = rows.first().ok_or_else(|| {
        DetectError::Malformed(format!("the {} '{id}' has no catalog row", kind.as_str()))
    })?;
    let mut found = [scan_row(kind, row)?.0];
    enrich(graph, &mut found).await?;
    let [found] = found;
    Ok(found)
}

/// The slim scan of `kind`'s objects, or of the `one` whose concept id is `$id`. The label is a
/// fixed schema type, never input.
fn scan_query(kind: StixKind, one: bool) -> String {
    let platforms = if kind.owns_platform() {
        ", \"platforms\": [ $o.platform ]"
    } else {
        ""
    };
    let metadata = if kind.uses_techniques() {
        ", \"metadata\": $o.metadata-json"
    } else {
        ""
    };
    let (given, only) = if one {
        ("given $id: string; ", "$c == $id; ")
    } else {
        ("", "")
    };
    format!(
        "{given}match $o isa! {}, has concept-id $c; {only}\
         fetch {{ \"concept_id\": $c, \"title\": $o.title, \"attack_id\": $o.attack-id, \
                 \"retired_attack_id\": $o.retired-attack-id, \"stix_id\": $o.stix-id, \
                 \"revoked\": $o.revoked, \"deprecated\": $o.deprecated, \
                 \"retired_at\": $o.retired-at{platforms}{metadata} }};",
        kind.as_str()
    )
}

/// An object's other names.
#[derive(Default)]
struct OtherNames {
    all: Vec<String>,
    /// Whether the source wrote some that are not text.
    skipped: bool,
}

/// A scanned object, before enrichment, and its other names.
fn scan_row(kind: StixKind, row: &Value) -> Result<(StixRow, OtherNames), DetectError> {
    let flag = |name: &str| match row.get(name) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(DetectError::Malformed(format!(
            "a catalog row has a wrongly typed `{name}`: {row}"
        ))),
    };
    let (revoked, deprecated) = (flag("revoked")?, flag("deprecated")?);
    let retired_at = datetime(row, "retired_at")?;
    let platforms = if kind.owns_platform() {
        let mut platforms = strings(row, "platforms").map_err(DetectError::Malformed)?;
        platforms.sort();
        platforms.dedup();
        platforms
    } else {
        Vec::new()
    };
    let title = opt_str(row, "title");
    let names = if kind.uses_techniques() {
        other_names(row, title.as_deref())?
    } else {
        OtherNames::default()
    };
    let row = StixRow {
        concept_id: field(row, "concept_id")?,
        kind,
        attack_id: opt_str(row, "attack_id"),
        retired_attack_id: opt_str(row, "retired_attack_id"),
        stix_id: opt_str(row, "stix_id"),
        title,
        also_known_as: names
            .all
            .iter()
            .take(MAX_OTHER_NAMES)
            .map(|n| cut_chars(n, MAX_NAME_CHARS))
            .collect(),
        matched_name: None,
        description: None,
        live: !revoked && !deprecated && retired_at.is_none(),
        revoked,
        deprecated,
        retired_at,
        platforms,
        tactics: Vec::new(),
        parent: None,
        replaced_by: None,
    };
    Ok((row, names))
}

/// The names of `row`'s stored STIX object other than `title`, each once ignoring case.
/// STIX lists them under `aliases`, and ATT&CK under a key of its own for software. Sync
/// stores what a source wrote unchecked, so a name that is not text is skipped: it must not
/// keep the other objects from being found.
fn other_names(row: &Value, title: Option<&str>) -> Result<OtherNames, DetectError> {
    let mut names = OtherNames::default();
    let Some(stix) = stored_stix_if_any(row)? else {
        return Ok(names);
    };
    let mut seen: BTreeSet<String> = title.map(|t| t.trim().to_lowercase()).into_iter().collect();
    for written in ["aliases", "x_mitre_aliases"].map(|key| stix.get(key)) {
        let Some(written) = written else { continue };
        let Some(entries) = written.as_array() else {
            names.skipped = true;
            continue;
        };
        for entry in entries {
            let Some(name) = entry.as_str().map(str::trim) else {
                names.skipped = true;
                continue;
            };
            if !name.is_empty() && seen.insert(name.to_lowercase()) {
                names.all.push(name.to_string());
            }
        }
    }
    Ok(names)
}

/// `row`'s datetime `name` in the driver's form (zone-less UTC, or RFC 3339).
pub(crate) fn datetime(row: &Value, name: &str) -> Result<Option<DateTime>, DetectError> {
    let malformed = || DetectError::Malformed(format!("a graph row has a bad `{name}`: {row}"));
    match row.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%.f")
            .map(|naive| naive.and_utc())
            .or_else(|_| chrono::DateTime::parse_from_rfc3339(s).map(|t| t.to_utc()))
            .map(Some)
            .map_err(|_| malformed()),
        Some(_) => Err(malformed()),
    }
}

/// Every technique's tactics, as the uppercased ATT&CK ids, by technique concept id.
/// Compared in Rust because a stored id need not be uppercase.
async fn technique_tactics(
    graph: &dyn GraphReader,
) -> Result<BTreeMap<String, BTreeSet<String>>, DetectError> {
    let rows = read(
        graph,
        "match technique-tactic (technique: $t, tactic: $x); \
         fetch { \"technique\": $t.concept-id, \"tactic\": $x.attack-id };",
        &[],
        &[],
    )
    .await?;
    let mut by_technique: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for row in &rows {
        if let Some(tactic) = opt_str(row, "tactic") {
            by_technique
                .entry(field(row, "technique")?)
                .or_default()
                .insert(tactic.to_uppercase());
        }
    }
    Ok(by_technique)
}

/// Whether the lowercase `q` is in the row's title or ATT&CK id, or in its retired
/// ATT&CK id when retired rows are included. The STIX id matches only when it equals
/// `q`, or by substring when `q` contains `--`, so a UUID's hex digits do not match.
pub(super) fn matches_q(row: &StixRow, q: &str, include_retired: bool) -> bool {
    let has = |v: &Option<String>| v.as_ref().is_some_and(|v| v.to_lowercase().contains(q));
    let stix_id = row.stix_id.as_ref();
    has(&row.title)
        || has(&row.attack_id)
        || stix_id.is_some_and(|id| matches_stix_id(id, q))
        || (include_retired && has(&row.retired_attack_id))
}

/// Whether the STIX id `id` equals the lowercase `q`, or contains it when `q` has a `--`.
pub(super) fn matches_stix_id(id: &str, q: &str) -> bool {
    let id = id.to_lowercase();
    id == q || (q.contains("--") && id.contains(q))
}

/// The place in the order of `row`, whose other names are `names`.
pub(super) fn key_of(
    row: &StixRow,
    names: &[String],
    q: Option<&str>,
    include_retired: bool,
) -> CatalogKey {
    let same = |v: &Option<String>| {
        v.as_ref()
            .is_some_and(|v| Some(v.to_lowercase().as_str()) == q)
    };
    let rank = match q {
        None => 0,
        Some(q) => {
            let mut called = row.title.iter().chain(names).map(|n| n.to_lowercase());
            if same(&row.attack_id)
                || same(&row.stix_id)
                || (include_retired && same(&row.retired_attack_id))
                || called.clone().any(|n| n == q)
            {
                0
            } else if called.any(|n| n.starts_with(q)) {
                1
            } else {
                2
            }
        }
    };
    let attack = row.attack_id.as_ref().or(row.retired_attack_id.as_ref());
    CatalogKey {
        rank,
        kind: row.kind,
        no_attack: attack.is_none(),
        attack_key: attack.map_or_else(String::new, |a| cut(a, MAX_ATTACK_KEY).to_string()),
        no_title: row.title.is_none(),
        title_key: row.title.as_ref().map_or_else(String::new, |t| {
            cut(&t.to_lowercase(), MAX_TITLE_KEY).to_string()
        }),
        concept_id: row.concept_id.clone(),
    }
}

/// The longest prefix of `s` of at most `max` bytes that ends on a char boundary.
fn cut(s: &str, max: usize) -> &str {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// The first `max` characters of `s`.
pub(super) fn cut_chars(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

/// Fills the page's rows with what the scan left out.
pub(super) async fn enrich(
    graph: &dyn GraphReader,
    rows: &mut [StixRow],
) -> Result<(), DetectError> {
    if rows.is_empty() {
        return Ok(());
    }
    let ids: Vec<Vec<&str>> = rows.iter().map(|r| vec![r.concept_id.as_str()]).collect();
    let docs = read_rows(
        graph,
        "given $id: string; \
         match $o isa cyber-object, has concept-id $c; $c == $id; \
         fetch { \"concept_id\": $c, \"description\": $o.description, \
                 \"tactics\": [ match technique-tactic (technique: $o, tactic: $x); \
                                $x has attack-id $a; fetch { \"id\": $a }; ], \
                 \"parent\": [ match subtechnique-of (subtechnique: $o, parent: $p); \
                               $p has concept-id $pc; fetch { \"id\": $pc }; ], \
                 \"replaced_by\": [ match revoked-by (revoked: $o, replacement: $r); \
                                    $r has concept-id $rc; fetch { \"id\": $rc }; ] };",
        &["id"],
        &ids,
    )
    .await?;
    let mut by_id: BTreeMap<String, &Value> = BTreeMap::new();
    for doc in &docs {
        by_id.insert(field(doc, "concept_id")?, doc);
    }
    for row in rows {
        let Some(doc) = by_id.get(&row.concept_id) else {
            continue;
        };
        row.description = opt_str(doc, "description");
        let mut tactics = ids_of(doc, "tactics")?;
        tactics.sort();
        tactics.dedup();
        row.tactics = tactics;
        row.parent = ids_of(doc, "parent")?.into_iter().min();
        row.replaced_by = ids_of(doc, "replaced_by")?.into_iter().min();
    }
    Ok(())
}

/// The `id` of each object in `row`'s list `name`.
fn ids_of(row: &Value, name: &str) -> Result<Vec<String>, DetectError> {
    let malformed = || DetectError::Malformed(format!("a catalog row has a bad `{name}`: {row}"));
    row.get(name)
        .and_then(Value::as_array)
        .ok_or_else(malformed)?
        .iter()
        .map(|v| v.get("id").and_then(Value::as_str).map(str::to_string))
        .collect::<Option<Vec<_>>>()
        .ok_or_else(malformed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::CatalogFilter;
    use crate::detect::testing::ScriptedReader;
    use gecko_extension_api::GraphValue;
    use serde_json::json;

    fn filter(kinds: &str, q: Option<&str>, include_retired: bool) -> CatalogFilter {
        CatalogFilter::new(Some(kinds), q, None, None, include_retired).expect("filter")
    }

    fn req(filter: CatalogFilter, limit: usize, after: Option<CatalogKey>) -> CatalogRequest {
        CatalogRequest::new(filter, Some(limit), after).expect("request")
    }

    /// A scanned object of a kind with no platforms.
    fn obj(cid: &str, title: Option<&str>, attack: Option<&str>, stix: &str) -> Value {
        json!({ "concept_id": cid, "title": title, "attack_id": attack,
                "retired_attack_id": null, "stix_id": stix, "revoked": false,
                "deprecated": false, "retired_at": null })
    }

    fn with(mut row: Value, key: &str, value: Value) -> Value {
        row[key] = value;
        row
    }

    /// Scans, then one empty enrichment reply per page row.
    async fn run(
        scans: Vec<Vec<Value>>,
        page: usize,
        request: &CatalogRequest,
    ) -> Result<CatalogPage, DetectError> {
        let mut replies = scans;
        replies.extend((0..page).map(|_| vec![]));
        stix_catalog(&ScriptedReader::new(replies), request).await
    }

    fn ids(page: &CatalogPage) -> Vec<&str> {
        page.rows.iter().map(|r| r.concept_id.as_str()).collect()
    }

    fn invalid_field(err: DetectError) -> String {
        match err {
            DetectError::InvalidInput { field, .. } => field,
            other => panic!("not an InvalidInput: {other}"),
        }
    }

    #[tokio::test]
    async fn q_matches_a_stix_id_only_exactly_or_with_a_double_dash() {
        let uuid = "intrusion-set--c2c2c2c2-0000-4000-8000-000000000001";
        let scan = || {
            vec![vec![
                obj("g/one", Some("Alpha"), Some("G0001"), uuid),
                obj(
                    "g/two",
                    Some("Beta"),
                    Some("G0002"),
                    "intrusion-set--11111111-0000-4000-8000-000000000002",
                ),
            ]]
        };
        let by = |q: &'static str, rows: usize| async move {
            let r = req(filter("intrusion-set", Some(q), false), 10, None);
            let page = run(scan(), rows, &r).await.expect("page");
            ids(&page).iter().map(|s| s.to_string()).collect::<Vec<_>>()
        };
        assert!(by("c2", 0).await.is_empty());
        assert_eq!(by("intrusion-set--c2c2", 1).await, vec!["g/one"]);
        assert_eq!(by(uuid, 1).await, vec!["g/one"]);
        let ranked = vec![vec![
            obj(
                "g/title",
                Some("c2 tooling"),
                Some("G0003"),
                "intrusion-set--zzz",
            ),
            obj("g/exact", Some("Zed"), Some("G0004"), "c2"),
        ]];
        let r = req(filter("intrusion-set", Some("c2"), false), 10, None);
        let page = run(ranked, 2, &r).await.expect("page");
        assert_eq!(ids(&page), ["g/exact", "g/title"]);
    }

    #[test]
    fn catalog_filter_refuses_bad_input() {
        let bad = |kinds, q, platform, tactic| {
            invalid_field(
                CatalogFilter::new(kinds, q, platform, tactic, false).expect_err("refused"),
            )
        };
        assert_eq!(bad(Some(""), None, None, None), "type");
        assert_eq!(bad(Some("tool,tool"), None, None, None), "type");
        assert_eq!(bad(Some("sensor"), None, None, None), "type");
        assert_eq!(bad(None, Some("  "), None, None), "q");
        let long = "x".repeat(201);
        assert_eq!(bad(None, Some(&long), None, None), "q");
        assert_eq!(bad(None, None, Some(" "), None), "platform");
        assert_eq!(bad(None, None, None, Some("")), "tactic");
        let ok = filter("tool", None, false);
        for limit in [0, 201] {
            let err = CatalogRequest::new(ok.clone(), Some(limit), None).expect_err("refused");
            assert_eq!(invalid_field(err), "limit");
        }
        let f = CatalogFilter::new(
            Some("tool, malware"),
            Some(" Foo "),
            Some(" Win "),
            Some("ta1"),
            true,
        )
        .expect("filter");
        assert_eq!(
            f.cursor_filters(),
            [
                Some("malware,tool".to_string()),
                Some("foo".to_string()),
                Some("win".to_string()),
                Some("TA1".to_string()),
                Some("true".to_string()),
            ]
        );
    }

    #[tokio::test]
    async fn catalog_never_scans_unlisted_types() {
        let graph = ScriptedReader::new(vec![vec![]; 8]);
        let f = CatalogFilter::new(None, None, None, None, false).expect("filter");
        let page = stix_catalog(&graph, &req(f, 10, None)).await.expect("page");
        assert_eq!(page.total, 0);
        let calls = graph.calls();
        assert_eq!(calls.len(), 8);
        for (call, kind) in calls.iter().zip(StixKind::ALL) {
            assert!(
                call.0.contains(&format!("isa! {}, ", kind.as_str())),
                "{}",
                call.0
            );
            assert!(!call.0.contains("cyber-object") && !call.0.contains("sensor"));
        }
    }

    #[tokio::test]
    async fn catalog_liveness_reads_explicit_false() {
        let scan = || {
            vec![vec![
                with(obj("a", Some("A"), None, "s-a"), "platforms", json!([])),
                with(
                    with(obj("b", Some("B"), None, "s-b"), "revoked", json!(true)),
                    "platforms",
                    json!([]),
                ),
                with(
                    with(
                        obj("c", Some("C"), None, "s-c"),
                        "retired_at",
                        json!("2026-12-04T02:50:23.272376000"),
                    ),
                    "platforms",
                    json!([]),
                ),
            ]]
        };
        let page = run(scan(), 1, &req(filter("tool", None, false), 10, None))
            .await
            .expect("page");
        assert_eq!((page.total, ids(&page)), (1, vec!["a"]));
        assert!(page.rows[0].live);
        let page = run(scan(), 3, &req(filter("tool", None, true), 10, None))
            .await
            .expect("page");
        assert_eq!(ids(&page), ["a", "b", "c"]);
        assert!(page.rows[1].revoked && !page.rows[1].live);
        assert!(page.rows[2].retired_at.is_some() && !page.rows[2].live);
    }

    #[tokio::test]
    async fn catalog_q_matches_each_field_literally() {
        let rows = || {
            vec![vec![
                obj("t", Some("Needle title"), None, "intrusion-set--1"),
                obj("a", Some("Other"), Some("G0099"), "intrusion-set--2"),
                obj("s", Some("Else"), None, "intrusion-set--ZZ-needle"),
                with(
                    obj("r", Some("Gone"), None, "intrusion-set--4"),
                    "retired_attack_id",
                    json!("G0001"),
                ),
                obj("d", Some("a.b \"x\""), None, "intrusion-set--5"),
                obj("e", Some("Évasion"), None, "intrusion-set--6"),
            ]]
        };
        let hits = |q: &'static str, retired: bool, page: usize| {
            let request = req(filter("intrusion-set", Some(q), retired), 10, None);
            async move {
                let page = run(rows(), page, &request).await.expect("page");
                page.rows
                    .iter()
                    .map(|r| r.concept_id.clone())
                    .collect::<Vec<_>>()
            }
        };
        assert_eq!(hits("needle", false, 1).await, ["t"]);
        assert_eq!(hits("--zz-needle", false, 1).await, ["s"]);
        assert_eq!(hits("g0099", false, 1).await, ["a"]);
        assert!(hits("g0001", false, 0).await.is_empty());
        assert_eq!(hits("g0001", true, 1).await, ["r"]);
        assert_eq!(hits(".*", false, 0).await.len(), 0);
        assert_eq!(hits("a.b", false, 1).await, ["d"]);
        assert_eq!(hits("\"", false, 1).await, ["d"]);
        assert_eq!(hits("é", false, 1).await, ["e"]);
    }

    #[tokio::test]
    async fn catalog_ranks_exact_id_then_title_prefix_then_substring() {
        let plat = |row| with(row, "platforms", json!([]));
        let scan = vec![vec![
            plat(obj(
                "d",
                Some("zzz t1059 inside"),
                None,
                "attack-pattern--d",
            )),
            plat(obj(
                "a",
                Some("Other"),
                Some("T1059.001"),
                "attack-pattern--a",
            )),
            plat(obj("b", Some("T1059 thing"), None, "attack-pattern--b")),
            plat(obj("c", Some("Exact"), Some("T1059"), "attack-pattern--c")),
        ]];
        let request = req(filter("attack-pattern", Some("t1059"), false), 10, None);
        let page = run(scan, 4, &request).await.expect("page");
        assert_eq!(ids(&page), ["c", "b", "a", "d"]);
    }

    #[tokio::test]
    async fn catalog_filters_by_platform_and_tactic() {
        let plat = |row, p: Value| with(row, "platforms", p);
        let scan = || {
            vec![
                vec![obj("g", Some("G"), None, "intrusion-set--g")],
                vec![
                    plat(
                        obj("t1", Some("One"), Some("T1"), "ap--1"),
                        json!(["Windows"]),
                    ),
                    plat(
                        obj("t2", Some("Two"), Some("T2"), "ap--2"),
                        json!(["Linux"]),
                    ),
                    plat(
                        obj("t3", Some("Three"), Some("T3"), "ap--3"),
                        json!(["Windows", "Linux"]),
                    ),
                ],
            ]
        };
        let mut f = filter("intrusion-set,attack-pattern", None, false);
        f.platform = Some("windows".into());
        let page = run(scan(), 2, &req(f, 10, None)).await.expect("page");
        assert_eq!(ids(&page), ["t1", "t3"]);

        let pairs = |tactic: &str| {
            vec![
                json!({ "technique": "t1", "tactic": "TA0002" }),
                json!({ "technique": "t2", "tactic": "TA0001" }),
                json!({ "technique": "t3", "tactic": tactic }),
                json!({ "technique": "t3", "tactic": null }),
            ]
        };
        let mut f = filter("attack-pattern", None, false);
        f.tactic = Some("TA0002".into());
        let mut scans = vec![scan().remove(1)];
        scans.push(pairs("ta0002"));
        let page = run(scans, 2, &req(f.clone(), 10, None))
            .await
            .expect("page");
        assert_eq!(ids(&page), ["t1", "t3"]);

        f.tactic = Some("TA9999".into());
        let mut scans = vec![scan().remove(1)];
        scans.push(pairs("ta0002"));
        let page = run(scans, 0, &req(f, 10, None)).await.expect("page");
        assert_eq!((page.total, page.rows.len()), (0, 0));

        // No technique kind selected: nothing matches, and the pairs are not read.
        let mut f = filter("tool", None, false);
        f.tactic = Some("TA0002".into());
        let page = run(vec![vec![]], 0, &req(f, 10, None)).await.expect("page");
        assert_eq!(page.total, 0);
    }

    #[tokio::test]
    async fn catalog_pages_by_key() {
        let scan = || {
            vec![
                ["a", "b", "c", "d", "e"]
                    .map(|c| with(obj(c, Some(c), None, c), "platforms", json!([])))
                    .to_vec(),
            ]
        };
        let first = run(scan(), 2, &req(filter("tool", None, false), 2, None))
            .await
            .expect("page");
        assert_eq!((first.total, ids(&first)), (5, vec!["a", "b"]));
        let second = run(
            scan(),
            2,
            &req(filter("tool", None, false), 2, first.last.clone()),
        )
        .await
        .expect("page");
        assert_eq!((second.total, ids(&second)), (5, vec!["c", "d"]));
        assert!(second.last.is_some());
        let third = run(
            scan(),
            1,
            &req(filter("tool", None, false), 2, second.last.clone()),
        )
        .await
        .expect("page");
        assert_eq!(ids(&third), ["e"]);
        assert_eq!(third.last, None);
    }

    #[test]
    fn catalog_key_round_trips_and_refuses_garbage() {
        let key = CatalogKey {
            rank: 2,
            kind: StixKind::Tool,
            no_attack: false,
            attack_key: "É\u{1}\n".into(),
            no_title: true,
            title_key: String::new(),
            concept_id: "stix/tool/\u{7f}é".into(),
        };
        let bytes = key.to_bytes();
        assert_eq!(CatalogKey::from_bytes(&bytes), Some(key));
        assert_eq!(CatalogKey::from_bytes(&bytes[..bytes.len() - 1]), None);
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(CatalogKey::from_bytes(&longer), None);
        assert_eq!(CatalogKey::from_bytes(&[]), None);
        assert_eq!(
            CatalogKey::from_bytes(&[9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            None
        );
        assert_eq!(
            CatalogKey::from_bytes(&[0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            None
        );
        assert_eq!(
            CatalogKey::from_bytes(&[0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0]),
            None
        );
        assert_eq!(
            CatalogKey::from_bytes(&[0, 0, 0, 0, 1, 0xff, 0, 0, 0, 0, 0]),
            None
        );

        let big = CatalogKey {
            rank: 1,
            kind: StixKind::Tactic,
            no_attack: false,
            attack_key: "é".repeat(32),
            no_title: false,
            title_key: "x".repeat(256),
            concept_id: "c".repeat(100),
        };
        assert!(big.to_bytes().len() <= 2048);
    }

    #[tokio::test]
    async fn catalog_enriches_only_the_page() {
        let scan = ["a", "b", "c", "d", "e"]
            .map(|c| with(obj(c, Some(c), None, c), "platforms", json!([])))
            .to_vec();
        let graph = ScriptedReader::new(vec![scan, vec![], vec![]]);
        let page = stix_catalog(&graph, &req(filter("tool", None, false), 2, None))
            .await
            .expect("page");
        assert_eq!(page.total, 5);
        let calls = graph.calls();
        assert_eq!(calls.len(), 3);
        assert_eq!(calls[1].1, [GraphValue::from("a")]);
        assert_eq!(calls[2].1, [GraphValue::from("b")]);
    }

    #[tokio::test]
    async fn catalog_never_fetches_platform_on_cyber_object() {
        let graph = ScriptedReader::new(vec![
            vec![with(obj("t", Some("T"), None, "s"), "platforms", json!([]))],
            vec![],
        ]);
        stix_catalog(&graph, &req(filter("tool", None, false), 5, None))
            .await
            .expect("page");
        let calls = graph.calls();
        assert_eq!(calls.len(), 2);
        for (query, _) in calls {
            assert!(
                !(query.contains("cyber-object") && query.contains("platform")),
                "{query}"
            );
        }
    }

    /// `obj` with a stored STIX object that has `extra`'s keys.
    fn named(cid: &str, title: &str, extra: Value) -> Value {
        let metadata = json!({ "stix-object": extra.to_string() }).to_string();
        with(
            obj(cid, Some(title), None, &format!("intrusion-set--{cid}")),
            "metadata",
            json!(metadata),
        )
    }

    /// catches: names that are not searched, and the own name or a repeat shown.
    #[tokio::test]
    async fn another_name_finds_an_object() {
        let scan = || {
            let names = json!({ "aliases": ["APT29", " Cozy Bear ", "cozy bear", " "] });
            vec![vec![named("a", "APT29", names)]]
        };
        let r = req(filter("intrusion-set", Some("COZY BEAR"), false), 10, None);
        let page = run(scan(), 1, &r).await.expect("page");
        assert_eq!(ids(&page), ["a"]);
        assert_eq!(page.rows[0].also_known_as, ["Cozy Bear"]);
        assert_eq!(page.rows[0].matched_name.as_deref(), Some("Cozy Bear"));

        let r = req(filter("intrusion-set", Some("APT29"), false), 10, None);
        let page = run(scan(), 1, &r).await.expect("page");
        assert_eq!(page.rows[0].also_known_as, ["Cozy Bear"]);
        assert_eq!(page.rows[0].matched_name, None);
    }

    /// catches: an exact name ranked with the names that only start like it.
    #[tokio::test]
    async fn an_exact_name_comes_before_a_prefix() {
        let scan = vec![vec![
            named("a-prefix", "Akira Tools", json!({})),
            named("b-other", "Storm", json!({ "aliases": ["akira"] })),
            named("c-title", "Akira", json!({})),
            named("d-prefix", "Aaa", json!({ "aliases": ["Akira Two"] })),
            named("e-inside", "Aab", json!({ "aliases": ["The Akira"] })),
        ]];
        let r = req(filter("intrusion-set", Some("akira"), false), 10, None);
        let page = run(scan, 5, &r).await.expect("page");
        assert_eq!(
            ids(&page),
            ["c-title", "b-other", "d-prefix", "a-prefix", "e-inside"]
        );
    }

    /// catches: STIX's own key or ATT&CK's ignored.
    #[tokio::test]
    async fn software_names_come_from_either_key() {
        let plat = |row| with(row, "platforms", json!([]));
        let scan = vec![vec![
            plat(named("s", "One", json!({ "aliases": ["Needle A"] }))),
            plat(named(
                "x",
                "Two",
                json!({ "x_mitre_aliases": ["Needle B"] }),
            )),
        ]];
        let r = req(filter("malware", Some("needle"), false), 10, None);
        let page = run(scan, 2, &r).await.expect("page");
        assert_eq!(ids(&page), ["s", "x"]);
    }

    /// catches: one retired object, whose metadata is gone, that breaks every search.
    #[tokio::test]
    async fn an_object_without_metadata_has_no_other_names() {
        let gone = with(
            obj("gone", Some("Gone"), None, "intrusion-set--gone"),
            "metadata",
            Value::Null,
        );
        let scan = vec![vec![
            gone,
            named("a", "APT29", json!({ "aliases": ["Cozy Bear"] })),
        ]];
        let r = req(filter("intrusion-set", Some("cozy"), true), 10, None);
        let page = run(scan, 1, &r).await.expect("page");
        assert_eq!(ids(&page), ["a"]);
    }

    /// catches: one object whose names a source wrote wrongly that breaks every search.
    #[tokio::test]
    async fn a_badly_written_name_is_skipped_and_the_search_goes_on() {
        for bad in [json!("x"), json!({}), Value::Null, json!([1, null])] {
            for (key, other) in [
                ("aliases", "x_mitre_aliases"),
                ("x_mitre_aliases", "aliases"),
            ] {
                let scan = vec![vec![
                    named(
                        "a",
                        "A",
                        json!({ key: bad.clone(), other: [7, "Needle A"] }),
                    ),
                    named("b", "B", json!({ "aliases": ["Needle B"] })),
                ]];
                let r = req(filter("intrusion-set", Some("needle"), false), 10, None);
                let page = run(scan, 2, &r).await.expect("page");
                assert_eq!(ids(&page), ["a", "b"], "{key} {bad}");
                assert_eq!(page.rows[0].also_known_as, ["Needle A"], "{key} {bad}");
            }
        }
    }

    /// catches: a search cut with the list, and a cut inside a character, which panics.
    #[tokio::test]
    async fn a_name_past_the_cap_is_still_found() {
        let mut names: Vec<String> = (0..50).map(|n| format!("name {n}")).collect();
        names[0] = "é".repeat(201);
        names.push("The Last".into());
        let scan = vec![vec![named("a", "A", json!({ "aliases": names }))]];
        let r = req(filter("intrusion-set", Some("the last"), false), 10, None);
        let page = run(scan, 1, &r).await.expect("page");
        assert_eq!(ids(&page), ["a"]);
        assert_eq!(page.rows[0].also_known_as.len(), 50);
        assert_eq!(page.rows[0].also_known_as[0], "é".repeat(200));
        assert_eq!(page.rows[0].matched_name.as_deref(), Some("The Last"));
    }

    #[tokio::test]
    async fn catalog_enrichment_fills_the_row() {
        let scan = vec![with(
            obj("t", Some("T"), Some("T1"), "ap--t"),
            "platforms",
            json!(["Windows", "Linux"]),
        )];
        let doc = json!({
            "concept_id": "t", "description": "does things",
            "tactics": [{ "id": "TA0002" }, { "id": "TA0001" }],
            "parent": [{ "id": "stix/attack-pattern/p" }],
            "replaced_by": []
        });
        let graph = ScriptedReader::new(vec![scan, vec![doc]]);
        let page = stix_catalog(&graph, &req(filter("attack-pattern", None, false), 5, None))
            .await
            .expect("page");
        let row = &page.rows[0];
        assert_eq!(row.description.as_deref(), Some("does things"));
        assert_eq!(row.platforms, ["Linux", "Windows"]);
        assert_eq!(row.tactics, ["TA0001", "TA0002"]);
        assert_eq!(row.parent.as_deref(), Some("stix/attack-pattern/p"));
        assert_eq!(row.replaced_by, None);
    }
}
