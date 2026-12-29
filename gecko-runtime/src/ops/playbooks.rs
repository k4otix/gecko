//! Playbook discovery: the concepts `run` accepts, listed a page at a time or
//! opened one by one with their body.

use std::num::NonZeroUsize;

use chrono::{DateTime, Utc};

use gecko_engine::db::router::TypeDbRouter;
use gecko_engine::sandbox::wasm_executor::MAX_TIMEOUT_MS;
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;
use typedb_driver::concept::Value;
use typedb_driver::given::{GivenRowEntry, GivenRows};

use crate::Database;
use crate::error::RuntimeError;
use crate::ops::knowledge::{datetime, optional_str};
use crate::ops::list_guards::{
    MAX_LIST_FILTER_LEN, okf_status_guard, prefix_end, prefix_guard, stale_guard, text_guard,
};
use crate::ops::permissions::PlaybookPermission;
use crate::ops::query::{document_json, drain_limited};
use crate::ops::run::stored_timeout;
use crate::ops::{at_most, non_blank};

/// The noun naming a playbook document in a read error.
const PLAYBOOK: &str = "playbook";

/// The playbooks a page lists when no `limit` is given.
pub const DEFAULT_PLAYBOOK_PAGE: usize = 50;
/// The most playbooks one page lists.
pub const MAX_PLAYBOOK_PAGE: usize = 200;

/// A TypeQL `like` pattern matching a `code-block` with at least one character
/// that `str::trim` keeps: what makes a stored program runnable.
#[doc(hidden)]
pub const NON_BLANK: &str = r#""\\S""#;

/// A playbook's stored timeout, as [`playbook_timeout`] reads it: none stored, a
/// valid one, or one `run` refuses, with the message it refuses it with.
///
/// It serializes as `timeout_ms` when valid and `timeout_error` when invalid, each
/// omitted otherwise; deserializing refuses both at once and a `timeout_ms` outside
/// `1..=MAX_TIMEOUT_MS`, so `Valid` holds only an in-range value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(try_from = "TimeoutRecord", into = "TimeoutRecord")]
pub enum PlaybookTimeout {
    Default,
    Valid(u64),
    Invalid(String),
}

/// The wire form of [`PlaybookTimeout`].
#[derive(Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct TimeoutRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    timeout_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    timeout_error: Option<String>,
}

impl TryFrom<TimeoutRecord> for PlaybookTimeout {
    type Error = String;

    fn try_from(record: TimeoutRecord) -> Result<Self, Self::Error> {
        match (record.timeout_ms, record.timeout_error) {
            (None, None) => Ok(PlaybookTimeout::Default),
            (Some(t), None) if (1..=MAX_TIMEOUT_MS).contains(&t) => Ok(PlaybookTimeout::Valid(t)),
            (Some(t), None) => Err(format!("timeout_ms {t} is outside 1..={MAX_TIMEOUT_MS}")),
            (None, Some(e)) => Ok(PlaybookTimeout::Invalid(e)),
            (Some(_), Some(_)) => Err("timeout_ms and timeout_error are both set".to_string()),
        }
    }
}

impl From<PlaybookTimeout> for TimeoutRecord {
    fn from(timeout: PlaybookTimeout) -> Self {
        let (timeout_ms, timeout_error) = match timeout {
            PlaybookTimeout::Default => (None, None),
            PlaybookTimeout::Valid(t) => (Some(t), None),
            PlaybookTimeout::Invalid(e) => (None, Some(e)),
        };
        TimeoutRecord {
            timeout_ms,
            timeout_error,
        }
    }
}

/// The timeout of `concept_id` from its `timeout-ms` list projection; one `run`
/// would refuse is [`PlaybookTimeout::Invalid`] with `run`'s message.
pub(crate) fn playbook_timeout(concept_id: &str, projected: Option<&Json>) -> PlaybookTimeout {
    match stored_timeout(concept_id, projected) {
        Ok(None) => PlaybookTimeout::Default,
        Ok(Some(t)) => PlaybookTimeout::Valid(t),
        Err(RuntimeError::InvalidTimeout { message, .. }) => PlaybookTimeout::Invalid(message),
        Err(other) => PlaybookTimeout::Invalid(other.to_string()),
    }
}

/// Refuses a concept whose `retired-at` list projection is non-empty: a sync
/// retired it. A value that is not a string is an internal error.
pub(crate) fn check_retired(
    concept_id: &str,
    projected: Option<&Json>,
) -> Result<(), RuntimeError> {
    let Some(since) = projected.and_then(Json::as_array).and_then(|a| a.first()) else {
        return Ok(());
    };
    let Some(since) = since.as_str() else {
        return Err(RuntimeError::Internal {
            message: format!("concept `{concept_id}` has a non-string `retired-at`: {since}"),
            source: None,
        });
    };
    Err(RuntimeError::ConceptRetired {
        concept_id: concept_id.to_string(),
        since: since.to_string(),
    })
}

/// The first program in a `code-block` list projection with a character `trim`
/// keeps: the one `run` executes.
pub(crate) fn first_program(projected: Option<&Json>) -> Option<String> {
    projected?
        .as_array()?
        .iter()
        .filter_map(Json::as_str)
        .find(|code| !code.trim().is_empty())
        .map(str::to_string)
}

/// What to list. The filters combine with AND.
#[derive(Debug, Clone, Default)]
pub struct PlaybookListOpts {
    /// Only the playbooks this bundle contains.
    pub bundle: Option<String>,
    /// Only the playbooks whose concept id starts with this, case-sensitively.
    pub prefix: Option<String>,
    /// Only the playbooks whose concept id, title or description contains this,
    /// ignoring case.
    pub q: Option<String>,
    /// Only the playbooks with this `okf-status`; `stable` also matches one with none.
    pub okf_status: Option<String>,
    /// `true`: only those with a `stale-after` at or before now; `false`: only the others.
    pub stale: Option<bool>,
    /// The page size; [`DEFAULT_PLAYBOOK_PAGE`] when absent, at most
    /// [`MAX_PLAYBOOK_PAGE`].
    pub limit: Option<NonZeroUsize>,
    /// The `next_cursor` of the previous page.
    pub cursor: Option<String>,
}

/// One playbook: a concept `run` accepts, and what an agent needs to choose it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PlaybookSummary {
    pub concept_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Its OKF lifecycle status as written; absent means stable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub okf_status: Option<String>,
    /// The concepts that replace it, sorted.
    pub superseded_by: Vec<String>,
    /// The instant from which its content is stale.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale_after: Option<DateTime<Utc>>,
    /// Whether `stale_after` is at or before the request's now.
    pub is_stale: bool,
    /// The bundles containing it, sorted; none for a concept written outside a sync.
    pub bundles: Vec<String>,
    /// The host-capability scopes it grants, sorted.
    pub scopes: Vec<String>,
    #[serde(flatten)]
    pub timeout: PlaybookTimeout,
}

/// A playbook's OKF lifecycle as a run reports it: present when its status is not
/// stable, a concept replaces it, or it is stale.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PlaybookLifecycle {
    /// Its OKF lifecycle status as written; absent means stable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub okf_status: Option<String>,
    /// The concepts that replace it, sorted.
    pub superseded_by: Vec<String>,
    /// The instant from which its content is stale.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale_after: Option<DateTime<Utc>>,
    /// Whether `stale_after` is at or before the run's start.
    pub is_stale: bool,
}

impl PlaybookLifecycle {
    /// The lifecycle worth reporting, or `None` for a stable, current playbook that
    /// nothing replaces.
    pub fn of(
        okf_status: Option<String>,
        superseded_by: Vec<String>,
        stale_after: Option<DateTime<Utc>>,
        now: DateTime<Utc>,
    ) -> Option<Self> {
        let is_stale = stale_after.is_some_and(|at| at <= now);
        let not_stable = okf_status.as_deref().is_some_and(|s| s != "stable");
        (not_stable || !superseded_by.is_empty() || is_stale).then_some(PlaybookLifecycle {
            okf_status,
            superseded_by,
            stale_after,
            is_stale,
        })
    }
}

/// One page of the playbook list, in `concept_id` order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PlaybookListOutcome {
    pub database: String,
    pub playbooks: Vec<PlaybookSummary>,
    pub has_more: bool,
    /// The cursor for the next page, when there is one.
    pub next_cursor: Option<String>,
}

/// One playbook with its markdown body: the prose and the code that say what
/// `gecko.args` it reads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PlaybookDetail {
    pub database: String,
    #[serde(flatten)]
    pub playbook: PlaybookSummary,
    /// One for each declared scope, by scope: whether a run may use it.
    pub permissions: Vec<PlaybookPermission>,
    /// The very text that a run executes, which `body` need not show as it is. An MCP
    /// answer leaves it out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
}

/// The pattern matching a runnable program of `$c`: a `code-block` that is not all
/// whitespace.
fn program_pattern() -> String {
    format!("$c has code-block $cb; $cb like {NON_BLANK};")
}

/// The guard keeping a concept with a runnable program, once however many it has.
pub(crate) fn executable_guard() -> String {
    format!("not {{ not {{ {} }}; }};\n", program_pattern())
}

/// The guard keeping a concept without a runnable program.
pub(crate) fn no_program_guard() -> String {
    format!("not {{ {} }};\n", program_pattern())
}

/// The guard keeping a concept the bundle named by `$bundle` contains, once however
/// many bundles contain it.
pub(crate) fn bundle_guard() -> &'static str {
    "not { not { $k isa containment, links (container: $b, member: $c); \
     $b has bundle-name $bn; $bn == $bundle; }; };\n"
}

/// The `fetch` stage of a playbook read: the summary fields, with `extra` entries
/// (each starting with a comma) appended.
fn summary_fetch(extra: &str) -> String {
    format!(
        r#"fetch {{
  "id": $cid,
  "title": $c.title,
  "description": $c.description,
  "scopes": [ $c.scope ],
  "bundles": [ match $sk isa containment, links (container: $sb, member: $c);
               $sb has bundle-name $sbn; fetch {{ "n": $sbn }}; ],
  "status": $c.okf-status,
  "stale_after": $c.stale-after,
  "superseded_by": [ match $so isa concept-supersession,
                       links (superseded-concept: $c, replacing-concept: $sr);
                       $sr has concept-id $srid; fetch {{ "id": $srid }}; ],
  "timeout": [ $c.timeout-ms ]{extra}
}};"#
    )
}

/// The strings of the list projection `field` of the `noun` document `doc`, each
/// read by `item`, sorted and deduplicated.
pub(crate) fn sorted_list(
    doc: &Json,
    field: &str,
    noun: &str,
    item: impl Fn(&Json) -> Option<&str>,
) -> Result<Vec<String>, RuntimeError> {
    let malformed = || RuntimeError::Internal {
        message: format!("{noun} field `{field}` is malformed: {doc}"),
        source: None,
    };
    let mut out = match doc.get(field) {
        None | Some(Json::Null) => Vec::new(),
        Some(Json::Array(items)) => items
            .iter()
            .map(|v| item(v).map(str::to_string).ok_or_else(malformed))
            .collect::<Result<Vec<_>, _>>()?,
        Some(_) => return Err(malformed()),
    };
    out.sort();
    out.dedup();
    Ok(out)
}

/// A playbook document of [`summary_fetch`] as a [`PlaybookSummary`], `is_stale`
/// judged against `now`.
pub(crate) fn summary(doc: &Json, now: DateTime<Utc>) -> Result<PlaybookSummary, RuntimeError> {
    let stale_after = datetime(doc, "stale_after")?;
    let concept_id = doc
        .get("id")
        .and_then(Json::as_str)
        .ok_or_else(|| RuntimeError::Internal {
            message: format!("playbook document without an id: {doc}"),
            source: None,
        })?
        .to_string();
    Ok(PlaybookSummary {
        title: optional_str(doc, "title", PLAYBOOK)?,
        description: optional_str(doc, "description", PLAYBOOK)?,
        okf_status: optional_str(doc, "status", PLAYBOOK)?,
        superseded_by: sorted_list(doc, "superseded_by", PLAYBOOK, |v| {
            v.get("id").and_then(Json::as_str)
        })?,
        is_stale: stale_after.is_some_and(|at| at <= now),
        stale_after,
        bundles: sorted_list(doc, "bundles", PLAYBOOK, |b| {
            b.get("n").and_then(Json::as_str)
        })?,
        scopes: sorted_list(doc, "scopes", PLAYBOOK, Json::as_str)?,
        timeout: playbook_timeout(&concept_id, doc.get("timeout")),
        concept_id,
    })
}

/// A refusal of a playbook read's own query: an internal error, since the caller
/// sent no query.
fn refused_read(err: typedb_driver::Error) -> RuntimeError {
    RuntimeError::internal("the playbook read query failed", err)
}

/// `bindings` bound as one `given` row, with its preamble declaring each variable's
/// type; none when nothing is bound. A string or a datetime binds; any other value
/// is an internal error.
pub(crate) fn given_row(
    bindings: Vec<(&str, Value)>,
) -> Result<(String, Option<GivenRows>), RuntimeError> {
    if bindings.is_empty() {
        return Ok((String::new(), None));
    }
    let mut decls = Vec::with_capacity(bindings.len());
    for (var, value) in &bindings {
        let ty = match value {
            Value::String(_) => "string",
            Value::Datetime(_) => "datetime",
            other => {
                return Err(RuntimeError::Internal {
                    message: format!("cannot bind `${var}` to {other:?}"),
                    source: None,
                });
            }
        };
        decls.push(format!("${var}: {ty}"));
    }
    let preamble = format!("given {};\n", decls.join(", "));
    let (vars, values): (Vec<String>, Vec<GivenRowEntry>) = bindings
        .into_iter()
        .map(|(var, value)| (var.to_string(), GivenRowEntry::Value(value)))
        .unzip();
    let mut given = GivenRows::new(vars, 1);
    given
        .push_row(values)
        .map_err(|e| RuntimeError::internal("Failed to bind the query values", e))?;
    Ok((preamble, Some(given)))
}

impl Database {
    /// A failed playbook read over `db`: a lost connection as such, anything else
    /// an internal error, since the caller sent no query.
    pub(crate) fn playbook_read_error(
        &self,
        db: &TypeDbRouter,
        err: typedb_driver::Error,
    ) -> RuntimeError {
        self.inner
            .request_error(db, Some("reading playbooks"), err, refused_read)
    }

    /// One page of the concepts `run` accepts: not retired, with a program that is
    /// not all whitespace, in `concept_id` order.
    pub async fn playbook_list(
        &self,
        opts: PlaybookListOpts,
    ) -> Result<PlaybookListOutcome, RuntimeError> {
        for (field, value) in [
            ("cursor", &opts.cursor),
            ("bundle", &opts.bundle),
            ("prefix", &opts.prefix),
            ("q", &opts.q),
            ("okf_status", &opts.okf_status),
        ] {
            if let Some(value) = value {
                non_blank(field, value)?;
            }
        }
        for (field, value) in [("prefix", &opts.prefix), ("q", &opts.q)] {
            if let Some(value) = value {
                at_most(field, value.chars().count(), MAX_LIST_FILTER_LEN)?;
            }
        }
        let limit = opts.limit.map_or(DEFAULT_PLAYBOOK_PAGE, NonZeroUsize::get);
        at_most("limit", limit, MAX_PLAYBOOK_PAGE)?;

        let db = self.inner.router(&self.name);
        let (mut bindings, mut guards) = (Vec::new(), String::new());
        if let Some(cursor) = opts.cursor {
            bindings.push(("cursor", Value::String(cursor)));
            guards.push_str("$cid > $cursor;\n");
        }
        if let Some(bundle) = opts.bundle {
            bindings.push(("bundle", Value::String(bundle)));
            guards.push_str(bundle_guard());
        }
        if let Some(prefix) = opts.prefix {
            let end = prefix_end(&prefix);
            guards.push_str(prefix_guard(end.is_some()));
            bindings.push(("prefix", Value::String(prefix)));
            if let Some(end) = end {
                bindings.push(("prefix_end", Value::String(end)));
            }
        }
        if let Some(q) = opts.q {
            bindings.push(("q", Value::String(q)));
            guards.push_str(text_guard());
        }
        if let Some(status) = opts.okf_status {
            guards.push_str(okf_status_guard(&status));
            bindings.push(("status", Value::String(status)));
        }
        let now = Utc::now();
        if let Some(stale) = opts.stale {
            bindings.push(("now", Value::Datetime(now.naive_utc())));
            guards.push_str(&stale_guard(stale));
        }
        guards.push_str("not { $c has retired-at $r; };\n");
        guards.push_str(&executable_guard());
        let (preamble, given) = given_row(bindings)?;
        // `limit` is a validated integer; TypeQL takes it inline. One row past the
        // page says whether more follow.
        let tql = format!(
            "{preamble}match $c isa concept, has concept-id $cid;\n{guards}\
             sort $cid asc; limit {};\n{}",
            limit + 1,
            summary_fetch("")
        );

        let open = self.open_query_on(db, &tql, given, refused_read).await?;
        if !open.answer.is_document_stream() {
            return Err(RuntimeError::Internal {
                message: "the playbook list query returned no document stream".to_string(),
                source: None,
            });
        }
        let mut playbooks = Vec::new();
        let read = drain_limited(
            open.answer.into_documents(),
            Some(limit),
            |e| self.playbook_read_error(&open.db, e),
            |doc| {
                playbooks.push(summary(&document_json(doc)?, now)?);
                Ok(())
            },
        )
        .await?;
        let next_cursor = if read.truncated {
            playbooks.last().map(|p| p.concept_id.clone())
        } else {
            None
        };
        Ok(PlaybookListOutcome {
            database: self.name.clone(),
            playbooks,
            has_more: read.truncated,
            next_cursor,
        })
    }

    /// The playbook `concept_id` with its body. Refuses it as `run` does when it
    /// does not exist, is retired or has no program; a stored timeout `run` would
    /// refuse is reported in its `timeout`, not as an error.
    pub async fn playbook(&self, concept_id: &str) -> Result<PlaybookDetail, RuntimeError> {
        non_blank("concept_id", concept_id)?;
        let db = self.inner.router(&self.name);
        let tql = format!(
            "given $id: string;\nmatch $c isa concept, has concept-id $cid; $cid == $id;\n{}",
            summary_fetch(
                r#", "body": $c.body, "code": [ $c.code-block ], "retired": [ $c.retired-at ]"#
            )
        );
        let (_, given) = given_row(vec![("id", Value::String(concept_id.to_string()))])?;

        let open = self.open_query_on(db, &tql, given, refused_read).await?;
        if !open.answer.is_document_stream() {
            return Err(RuntimeError::Internal {
                message: "the playbook query returned no document stream".to_string(),
                source: None,
            });
        }
        let mut doc: Option<Json> = None;
        drain_limited(
            open.answer.into_documents(),
            Some(1),
            |e| self.playbook_read_error(&open.db, e),
            |d| {
                doc = Some(document_json(d)?);
                Ok(())
            },
        )
        .await?;
        let Some(doc) = doc else {
            return Err(RuntimeError::NotFound {
                resource: "concept".to_string(),
                id: concept_id.to_string(),
                message: format!("Playbook '{concept_id}' not found."),
            });
        };
        check_retired(concept_id, doc.get("retired"))?;
        let Some(program) = first_program(doc.get("code")) else {
            return Err(RuntimeError::NotExecutable {
                concept_id: concept_id.to_string(),
                message: format!(
                    "Playbook '{concept_id}' has no executable program \
                     (no code fence matching its engine)."
                ),
            });
        };
        let playbook = summary(&doc, Utc::now())?;
        Ok(PlaybookDetail {
            database: self.name.clone(),
            permissions: self
                .playbook_permissions(concept_id, &program, &playbook.scopes)
                .await?,
            playbook,
            program: Some(program),
            body: optional_str(&doc, "body", PLAYBOOK)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ops::lifecycle::tests::assert_shape;
    use serde_json::json;
    use std::num::NonZeroUsize;

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct Wrapped {
        #[serde(flatten)]
        t: PlaybookTimeout,
    }

    #[test]
    fn timeout_serializes_each_state() {
        let wrap = |t| Wrapped { t };
        assert_shape(&wrap(PlaybookTimeout::Default), json!({}));
        assert_shape(
            &wrap(PlaybookTimeout::Valid(5000)),
            json!({ "timeout_ms": 5000 }),
        );
        assert_shape(
            &wrap(PlaybookTimeout::Invalid("m".into())),
            json!({ "timeout_error": "m" }),
        );
    }

    #[test]
    fn timeout_refuses_both_fields_and_out_of_range() {
        for bad in [
            json!({ "timeout_ms": 5, "timeout_error": "m" }),
            json!({ "timeout_ms": 0 }),
            json!({ "timeout_ms": MAX_TIMEOUT_MS + 1 }),
        ] {
            assert!(
                serde_json::from_value::<Wrapped>(bad.clone()).is_err(),
                "accepted {bad}"
            );
        }
    }

    #[test]
    fn playbook_timeout_maps_an_invalid_store_to_its_message() {
        match playbook_timeout("pb/x", Some(&json!([700000]))) {
            PlaybookTimeout::Invalid(m) => {
                assert!(m.contains("pb/x") && m.contains("timeout-ms"), "{m}")
            }
            other => panic!("expected Invalid, got {other:?}"),
        }
        assert_eq!(
            playbook_timeout("pb/x", Some(&json!([]))),
            PlaybookTimeout::Default
        );
        assert_eq!(playbook_timeout("pb/x", None), PlaybookTimeout::Default);
        assert_eq!(
            playbook_timeout("pb/x", Some(&json!([500]))),
            PlaybookTimeout::Valid(500)
        );
    }

    #[test]
    fn first_program_skips_blank_blocks() {
        assert_eq!(
            first_program(Some(&json!(["  \n", "x"]))),
            Some("x".to_string())
        );
        assert_eq!(first_program(Some(&json!(["  "]))), None);
        assert_eq!(first_program(Some(&json!([]))), None);
        assert_eq!(first_program(None), None);
    }

    fn row(id: &str) -> PlaybookSummary {
        PlaybookSummary {
            concept_id: id.into(),
            title: None,
            description: None,
            okf_status: None,
            superseded_by: vec![],
            stale_after: None,
            is_stale: false,
            bundles: vec![],
            scopes: vec![],
            timeout: PlaybookTimeout::Default,
        }
    }

    #[test]
    fn list_outcome_shape() {
        let full = PlaybookSummary {
            title: Some("T".into()),
            description: Some("D".into()),
            okf_status: Some("deprecated".into()),
            superseded_by: vec!["playbooks/n".into()],
            stale_after: Some(chrono::DateTime::UNIX_EPOCH),
            is_stale: true,
            bundles: vec!["alpha".into()],
            scopes: vec!["mem:recall".into()],
            timeout: PlaybookTimeout::Valid(500),
            ..row("playbooks/a")
        };
        assert_shape(
            &PlaybookListOutcome {
                database: "db".into(),
                playbooks: vec![full, row("playbooks/b")],
                has_more: true,
                next_cursor: Some("x".into()),
            },
            json!({
                "database": "db",
                "playbooks": [
                    {
                        "concept_id": "playbooks/a", "title": "T", "description": "D",
                        "okf_status": "deprecated", "superseded_by": ["playbooks/n"],
                        "stale_after": "1970-01-01T00:00:00Z", "is_stale": true,
                        "bundles": ["alpha"], "scopes": ["mem:recall"], "timeout_ms": 500
                    },
                    {
                        "concept_id": "playbooks/b", "superseded_by": [], "is_stale": false,
                        "bundles": [], "scopes": []
                    }
                ],
                "has_more": true,
                "next_cursor": "x"
            }),
        );
        assert_shape(
            &PlaybookListOutcome {
                database: "db".into(),
                playbooks: vec![],
                has_more: false,
                next_cursor: None,
            },
            json!({ "database": "db", "playbooks": [], "has_more": false, "next_cursor": null }),
        );
    }

    #[test]
    fn lifecycle_of_keys_on_each_condition() {
        let now = chrono::DateTime::UNIX_EPOCH + chrono::Duration::days(1);
        let of = |status: Option<&str>, by: &[&str], at: Option<DateTime<Utc>>| {
            PlaybookLifecycle::of(
                status.map(str::to_string),
                by.iter().map(|s| s.to_string()).collect(),
                at,
                now,
            )
        };
        assert_eq!(of(None, &[], None), None);
        assert_eq!(of(Some("stable"), &[], None), None);
        assert_eq!(of(None, &[], Some(now + chrono::Duration::days(1))), None);
        for status in ["draft", "deprecated", "experimental"] {
            assert_eq!(
                of(Some(status), &[], None),
                Some(PlaybookLifecycle {
                    okf_status: Some(status.into()),
                    superseded_by: vec![],
                    stale_after: None,
                    is_stale: false,
                })
            );
        }
        assert!(of(Some("stable"), &["pb/x"], None).is_some());
        assert_eq!(
            of(None, &[], Some(now)),
            Some(PlaybookLifecycle {
                okf_status: None,
                superseded_by: vec![],
                stale_after: Some(now),
                is_stale: true,
            })
        );
    }

    #[test]
    fn lifecycle_omits_absent_status_and_stale_after() {
        assert_shape(
            &PlaybookLifecycle {
                okf_status: None,
                superseded_by: vec![],
                stale_after: None,
                is_stale: true,
            },
            json!({ "superseded_by": [], "is_stale": true }),
        );
    }

    #[test]
    fn summary_sorts_and_dedups_bundles_and_scopes() {
        let doc = json!({
            "id": "playbooks/a",
            "title": null,
            "bundles": [{ "n": "beta" }, { "n": "alpha" }, { "n": "beta" }],
            "scopes": ["z:z", "a:a", "z:z"],
            "superseded_by": [{ "id": "pb/z" }, { "id": "pb/a" }, { "id": "pb/z" }],
            "stale_after": "2000-01-01T00:00:00.000000000",
            "timeout": [250]
        });
        let now = chrono::DateTime::parse_from_rfc3339("2000-01-01T00:00:00Z")
            .unwrap()
            .to_utc();
        let s = summary(&doc, now).unwrap();
        assert_eq!(s.superseded_by, ["pb/a", "pb/z"]);
        assert_eq!(s.stale_after, Some(now));
        assert!(s.is_stale, "stale at exactly stale_after");
        let before = summary(&doc, now - chrono::Duration::seconds(1)).unwrap();
        assert!(!before.is_stale);
        assert_eq!(s.bundles, ["alpha", "beta"]);
        assert_eq!(s.scopes, ["a:a", "z:z"]);
        assert_eq!(s.title, None);
        assert_eq!(s.timeout, PlaybookTimeout::Valid(250));
        assert!(matches!(
            summary(&json!({ "bundles": [], "scopes": [] }), now),
            Err(RuntimeError::Internal { .. })
        ));
    }

    #[tokio::test]
    async fn playbook_list_refuses_bad_input_before_io() {
        let db =
            crate::tests::runtime_at("127.0.0.1:1", crate::GeckoConfig::default()).database("x");
        let field = |r: Result<PlaybookListOutcome, RuntimeError>| match r {
            Err(RuntimeError::InvalidInput { field, .. }) => field,
            other => panic!("expected InvalidInput, got {other:?}"),
        };
        let opts = |bundle: Option<&str>, limit: usize, cursor: Option<&str>| PlaybookListOpts {
            bundle: bundle.map(str::to_string),
            limit: NonZeroUsize::new(limit),
            cursor: cursor.map(str::to_string),
            ..PlaybookListOpts::default()
        };
        let with = |f: fn(&mut PlaybookListOpts, String), v: String| {
            let mut o = opts(None, 5, None);
            f(&mut o, v);
            o
        };
        let set_prefix: fn(&mut PlaybookListOpts, String) = |o, v| o.prefix = Some(v);
        let set_q: fn(&mut PlaybookListOpts, String) = |o, v| o.q = Some(v);
        let set_status: fn(&mut PlaybookListOpts, String) = |o, v| o.okf_status = Some(v);
        let over = "x".repeat(MAX_LIST_FILTER_LEN + 1);
        for (name, set) in [("prefix", set_prefix), ("q", set_q)] {
            assert_eq!(field(db.playbook_list(with(set, " ".into())).await), name);
            assert_eq!(field(db.playbook_list(with(set, over.clone())).await), name);
        }
        assert_eq!(
            field(db.playbook_list(with(set_status, String::new())).await),
            "okf_status"
        );
        let at_cap = "é".repeat(MAX_LIST_FILTER_LEN);
        let err = db.playbook_list(with(set_q, at_cap)).await.unwrap_err();
        assert_eq!(
            err.to_envelope().code,
            crate::ErrorCode::TypedbUnreachable,
            "a filter at the cap, counted in chars, reaches I/O: {err:?}"
        );
        assert_eq!(
            field(db.playbook_list(opts(None, 5, Some(" "))).await),
            "cursor"
        );
        assert_eq!(
            field(db.playbook_list(opts(Some(""), 5, None)).await),
            "bundle"
        );
        assert_eq!(
            field(
                db.playbook_list(opts(None, MAX_PLAYBOOK_PAGE + 1, None))
                    .await
            ),
            "limit"
        );
        let err = db
            .playbook_list(opts(None, MAX_PLAYBOOK_PAGE, None))
            .await
            .unwrap_err();
        assert_eq!(
            err.to_envelope().code,
            crate::ErrorCode::TypedbUnreachable,
            "{err:?}"
        );
    }

    #[test]
    fn detail_shape() {
        let detail = |body: Option<&str>| PlaybookDetail {
            database: "db".into(),
            playbook: row("playbooks/a"),
            permissions: vec![],
            program: None,
            body: body.map(str::to_string),
        };
        assert_shape(
            &detail(Some("# A")),
            json!({
                "database": "db", "concept_id": "playbooks/a", "superseded_by": [],
                "is_stale": false, "bundles": [], "scopes": [], "permissions": [],
                "body": "# A"
            }),
        );
        assert_shape(
            &detail(None),
            json!({
                "database": "db", "concept_id": "playbooks/a", "superseded_by": [],
                "is_stale": false, "bundles": [], "scopes": [], "permissions": []
            }),
        );
        let timed = |timeout| PlaybookDetail {
            playbook: PlaybookSummary {
                timeout,
                ..row("playbooks/a")
            },
            ..detail(None)
        };
        assert_shape(
            &timed(PlaybookTimeout::Valid(500)),
            json!({
                "database": "db", "concept_id": "playbooks/a", "superseded_by": [],
                "is_stale": false, "bundles": [], "scopes": [], "permissions": [],
                "timeout_ms": 500
            }),
        );
        assert_shape(
            &timed(PlaybookTimeout::Invalid("bad".into())),
            json!({
                "database": "db", "concept_id": "playbooks/a", "superseded_by": [],
                "is_stale": false, "bundles": [], "scopes": [], "permissions": [],
                "timeout_error": "bad"
            }),
        );
    }

    #[tokio::test]
    async fn playbook_refuses_a_blank_id_before_io() {
        let db =
            crate::tests::runtime_at("127.0.0.1:1", crate::GeckoConfig::default()).database("x");
        assert!(
            matches!(
                db.playbook(" ").await,
                Err(RuntimeError::InvalidInput { ref field, .. }) if field == "concept_id"
            ),
            "blank id"
        );
        let err = db.playbook("playbooks/a").await.unwrap_err();
        assert_eq!(
            err.to_envelope().code,
            crate::ErrorCode::TypedbUnreachable,
            "{err:?}"
        );
    }

    #[test]
    fn check_retired_reads_since_or_refuses_a_non_string() {
        assert!(check_retired("pb/x", None).is_ok());
        assert!(check_retired("pb/x", Some(&json!([]))).is_ok());
        match check_retired("pb/x", Some(&json!(["2026-01-01T00:00:00"]))) {
            Err(RuntimeError::ConceptRetired { concept_id, since }) => {
                assert_eq!(
                    (concept_id.as_str(), since.as_str()),
                    ("pb/x", "2026-01-01T00:00:00")
                )
            }
            other => panic!("expected ConceptRetired, got {other:?}"),
        }
        assert!(matches!(
            check_retired("pb/x", Some(&json!([5]))),
            Err(RuntimeError::Internal { .. })
        ));
    }

    #[tokio::test]
    async fn a_failed_playbook_read_is_internal() {
        let db =
            crate::tests::runtime_at("127.0.0.1:1", crate::GeckoConfig::default()).database("x");
        let router = db.inner.router("x");
        let err = db.playbook_read_error(&router, typedb_driver::Error::Other("boom".into()));
        assert!(matches!(err, RuntimeError::Internal { .. }), "{err:?}");
        assert!(err.to_string().contains("boom"), "{err}");
    }
}
