//! Playbook discovery: the concepts `run` accepts, listed a page at a time or
//! opened one by one with their body.

use std::num::NonZeroUsize;

use gecko_engine::db::required::defines_attribute;
use gecko_engine::db::router::TypeDbRouter;
use gecko_engine::sandbox::wasm_executor::MAX_TIMEOUT_MS;
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;
use typedb_driver::concept::Value;
use typedb_driver::given::{GivenRowEntry, GivenRows};

use crate::error::RuntimeError;
use crate::ops::query::{document_json, drain_limited};
use crate::ops::run::stored_timeout;
use crate::ops::{at_most, non_blank};
use crate::{Database, RuntimeInner};

/// The playbooks a page lists when no `limit` is given.
pub const DEFAULT_PLAYBOOK_PAGE: usize = 50;
/// The most playbooks one page lists.
pub const MAX_PLAYBOOK_PAGE: usize = 200;

/// A TypeQL `like` pattern matching a `code-block` with at least one character
/// that `str::trim` keeps: what makes a stored program runnable.
#[doc(hidden)]
pub const NON_BLANK: &str = r#""\\S""#;

/// Which of `retired-at`, `timeout-ms` and `okf-status` this database's schema
/// defines. A query names one only when it is defined: TypeDB refuses an unknown
/// label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ConceptAttrs {
    pub retired_at: bool,
    pub timeout_ms: bool,
    pub okf_status: bool,
}

impl ConceptAttrs {
    /// Reads the database's schema once over `db`.
    pub(crate) async fn read(
        inner: &RuntimeInner,
        db: &mut TypeDbRouter,
    ) -> Result<ConceptAttrs, RuntimeError> {
        let schema = db
            .database_schema()
            .await
            .map_err(|e| inner.db_error(e, Some("Failed to read schema")))?;
        Ok(ConceptAttrs {
            retired_at: defines_attribute(&schema, "retired-at"),
            timeout_ms: defines_attribute(&schema, "timeout-ms"),
            okf_status: defines_attribute(&schema, "okf-status"),
        })
    }
}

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
    /// The bundles containing it, sorted; none for a concept written outside a sync.
    pub bundles: Vec<String>,
    /// The host-capability scopes it grants, sorted.
    pub scopes: Vec<String>,
    #[serde(flatten)]
    pub timeout: PlaybookTimeout,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
}

/// The guard keeping a concept with a runnable program, once however many it has.
fn executable_guard() -> String {
    format!("not {{ not {{ $c has code-block $cb; $cb like {NON_BLANK}; }}; }};\n")
}

/// The `fetch` stage of a playbook read: the summary fields, with `extra` entries
/// (each starting with a comma) appended.
fn summary_fetch(attrs: ConceptAttrs, extra: &str) -> String {
    let status = if attrs.okf_status {
        r#", "status": $c.okf-status"#
    } else {
        ""
    };
    let timeout = if attrs.timeout_ms {
        r#", "timeout": [ $c.timeout-ms ]"#
    } else {
        ""
    };
    format!(
        r#"fetch {{
  "id": $cid,
  "title": $c.title,
  "description": $c.description,
  "scopes": [ $c.scope ],
  "bundles": [ match $sk isa containment, links (container: $sb, member: $c);
               $sb has bundle-name $sbn; fetch {{ "n": $sbn }}; ]{status}{timeout}{extra}
}};"#
    )
}

/// `field` of `doc` as an optional string: absent or null is `None`.
fn optional_str(doc: &Json, field: &str) -> Result<Option<String>, RuntimeError> {
    match doc.get(field) {
        None | Some(Json::Null) => Ok(None),
        Some(Json::String(s)) => Ok(Some(s.clone())),
        Some(other) => Err(RuntimeError::Internal {
            message: format!("playbook field `{field}` is not a string: {other}"),
            source: None,
        }),
    }
}

/// The strings of the list projection `field` of `doc`, each read by `item`,
/// sorted and deduplicated.
fn sorted_list(
    doc: &Json,
    field: &str,
    item: impl Fn(&Json) -> Option<&str>,
) -> Result<Vec<String>, RuntimeError> {
    let malformed = || RuntimeError::Internal {
        message: format!("playbook field `{field}` is malformed: {doc}"),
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

/// A playbook document of [`summary_fetch`] as a [`PlaybookSummary`].
pub(crate) fn summary(doc: &Json) -> Result<PlaybookSummary, RuntimeError> {
    let concept_id = doc
        .get("id")
        .and_then(Json::as_str)
        .ok_or_else(|| RuntimeError::Internal {
            message: format!("playbook document without an id: {doc}"),
            source: None,
        })?
        .to_string();
    Ok(PlaybookSummary {
        title: optional_str(doc, "title")?,
        description: optional_str(doc, "description")?,
        okf_status: optional_str(doc, "status")?,
        bundles: sorted_list(doc, "bundles", |b| b.get("n").and_then(Json::as_str))?,
        scopes: sorted_list(doc, "scopes", Json::as_str)?,
        timeout: playbook_timeout(&concept_id, doc.get("timeout")),
        concept_id,
    })
}

/// A refusal of a playbook read's own query: an internal error, since the caller
/// sent no query.
fn refused_read(err: typedb_driver::Error) -> RuntimeError {
    RuntimeError::internal("the playbook read query failed", err)
}

/// `values` bound to `vars` as one `given` row, with its preamble; none when no
/// value is bound.
fn given_row(
    vars: Vec<&str>,
    values: Vec<String>,
) -> Result<(String, Option<GivenRows>), RuntimeError> {
    if vars.is_empty() {
        return Ok((String::new(), None));
    }
    let preamble = format!(
        "given {};\n",
        vars.iter()
            .map(|v| format!("${v}: string"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let mut given = GivenRows::new(vars.iter().map(|v| v.to_string()).collect(), 1);
    given
        .push_row(
            values
                .into_iter()
                .map(|v| GivenRowEntry::Value(Value::String(v)))
                .collect(),
        )
        .map_err(|e| RuntimeError::internal("Failed to bind the playbook query values", e))?;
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
        if let Some(cursor) = &opts.cursor {
            non_blank("cursor", cursor)?;
        }
        if let Some(bundle) = &opts.bundle {
            non_blank("bundle", bundle)?;
        }
        let limit = opts.limit.map_or(DEFAULT_PLAYBOOK_PAGE, NonZeroUsize::get);
        at_most("limit", limit, MAX_PLAYBOOK_PAGE)?;

        let mut db = self.inner.router(&self.name);
        let attrs = ConceptAttrs::read(&self.inner, &mut db).await?;
        let (mut vars, mut values, mut guards) = (Vec::new(), Vec::new(), String::new());
        if let Some(cursor) = opts.cursor {
            vars.push("cursor");
            values.push(cursor);
            guards.push_str("$cid > $cursor;\n");
        }
        if let Some(bundle) = opts.bundle {
            vars.push("bundle");
            values.push(bundle);
            guards.push_str(
                "not { not { $k isa containment, links (container: $b, member: $c); \
                 $b has bundle-name $bn; $bn == $bundle; }; };\n",
            );
        }
        if attrs.retired_at {
            guards.push_str("not { $c has retired-at $r; };\n");
        }
        guards.push_str(&executable_guard());
        let (preamble, given) = given_row(vars, values)?;
        // `limit` is a validated integer; TypeQL takes it inline. One row past the
        // page says whether more follow.
        let tql = format!(
            "{preamble}match $c isa concept, has concept-id $cid;\n{guards}\
             sort $cid asc; limit {};\n{}",
            limit + 1,
            summary_fetch(attrs, "")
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
                playbooks.push(summary(&document_json(doc)?)?);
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
        let mut db = self.inner.router(&self.name);
        let attrs = ConceptAttrs::read(&self.inner, &mut db).await?;
        let retired = if attrs.retired_at {
            r#", "retired": [ $c.retired-at ]"#
        } else {
            ""
        };
        let tql = format!(
            "given $id: string;\nmatch $c isa concept, has concept-id $cid; $cid == $id;\n{}",
            summary_fetch(
                attrs,
                &format!(r#", "body": $c.body, "code": [ $c.code-block ]{retired}"#)
            )
        );
        let (_, given) = given_row(vec!["id"], vec![concept_id.to_string()])?;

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
        if first_program(doc.get("code")).is_none() {
            return Err(RuntimeError::NotExecutable {
                concept_id: concept_id.to_string(),
                message: format!(
                    "Playbook '{concept_id}' has no executable program \
                     (no code fence matching its engine)."
                ),
            });
        }
        Ok(PlaybookDetail {
            database: self.name.clone(),
            playbook: summary(&doc)?,
            body: optional_str(&doc, "body")?,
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
                        "okf_status": "deprecated", "bundles": ["alpha"],
                        "scopes": ["mem:recall"], "timeout_ms": 500
                    },
                    { "concept_id": "playbooks/b", "bundles": [], "scopes": [] }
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
    fn summary_sorts_and_dedups_bundles_and_scopes() {
        let doc = json!({
            "id": "playbooks/a",
            "title": null,
            "bundles": [{ "n": "beta" }, { "n": "alpha" }, { "n": "beta" }],
            "scopes": ["z:z", "a:a", "z:z"],
            "timeout": [250]
        });
        let s = summary(&doc).unwrap();
        assert_eq!(s.bundles, ["alpha", "beta"]);
        assert_eq!(s.scopes, ["a:a", "z:z"]);
        assert_eq!(s.title, None);
        assert_eq!(s.timeout, PlaybookTimeout::Valid(250));
        assert!(matches!(
            summary(&json!({ "bundles": [], "scopes": [] })),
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
        };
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
            body: body.map(str::to_string),
        };
        assert_shape(
            &detail(Some("# A")),
            json!({
                "database": "db", "concept_id": "playbooks/a", "bundles": [], "scopes": [],
                "body": "# A"
            }),
        );
        assert_shape(
            &detail(None),
            json!({ "database": "db", "concept_id": "playbooks/a", "bundles": [], "scopes": [] }),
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
                "database": "db", "concept_id": "playbooks/a", "bundles": [], "scopes": [],
                "timeout_ms": 500
            }),
        );
        assert_shape(
            &timed(PlaybookTimeout::Invalid("bad".into())),
            json!({
                "database": "db", "concept_id": "playbooks/a", "bundles": [], "scopes": [],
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
