//! The concept list: one keyset page of concepts, filtered by their OKF fields, each
//! row without its body or code.

use std::num::NonZeroUsize;

use chrono::{DateTime, Utc};
use gecko_engine::db::router::TypeDbRouter;
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;
use typedb_driver::concept::Value;

use super::{ConceptAttrs, datetime, optional_str, required};
use crate::Database;
use crate::error::RuntimeError;
use crate::ops::playbooks::{
    NON_BLANK, bundle_guard, executable_guard, given_row, no_program_guard, sorted_list,
};
use crate::ops::query::{document_json, drain_limited};
use crate::ops::{at_most, non_blank};

/// The concepts a page lists when no `limit` is given.
pub const DEFAULT_CONCEPT_PAGE: usize = 50;
/// The most concepts one page lists.
pub const MAX_CONCEPT_PAGE: usize = 200;

/// The noun naming a concept document in a read error.
pub(super) const CONCEPT: &str = "concept";

/// A `trust_tier` filter value: one of the three OKF trust tiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum TrustTierFilter {
    Unverified,
    MachineConfirmed,
    HumanReviewed,
}

impl TrustTierFilter {
    /// The stored `trust-tier` value this filter matches.
    pub fn as_str(self) -> &'static str {
        match self {
            TrustTierFilter::Unverified => "unverified",
            TrustTierFilter::MachineConfirmed => "machine-confirmed",
            TrustTierFilter::HumanReviewed => "human-reviewed",
        }
    }
}

/// What to list. The filters combine with AND.
#[derive(Debug, Clone, Default)]
pub struct ConceptListOpts {
    /// Only the concepts this bundle contains.
    pub bundle: Option<String>,
    /// Only the concepts with this OKF `concept-type`, exactly.
    pub concept_type: Option<String>,
    /// Only the concepts with this tag, exactly.
    pub tag: Option<String>,
    /// Only the concepts with this trust tier; `unverified` also matches one with none.
    pub trust_tier: Option<TrustTierFilter>,
    /// Only the concepts with this `okf-status`; `stable` also matches one with none.
    pub okf_status: Option<String>,
    /// `true`: only those with a `stale-after` at or before now; `false`: only the others.
    pub stale: Option<bool>,
    /// Whether it has a `code-block` that is not all whitespace.
    pub has_program: Option<bool>,
    /// `true`: retired only; `false`: live only.
    pub retired: Option<bool>,
    /// The page size; [`DEFAULT_CONCEPT_PAGE`] when absent, at most
    /// [`MAX_CONCEPT_PAGE`].
    pub limit: Option<NonZeroUsize>,
    /// The `next_cursor` of the previous page.
    pub cursor: Option<String>,
}

/// One concept of the list: its identity and OKF fields, without its body or code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ConceptRow {
    pub concept_id: String,
    /// Its exact schema type (`concept`, or a subtype such as `attack-pattern`).
    pub entity_type: String,
    /// Its OKF `type`, as written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub concept_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// The bundles containing it, sorted; none for a concept written outside a sync.
    pub bundles: Vec<String>,
    /// Its tags, sorted.
    pub tags: Vec<String>,
    /// Its trust tier as stored; absent means unverified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_tier: Option<String>,
    /// Its OKF lifecycle status as written; absent means stable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub okf_status: Option<String>,
    /// The instant from which its content is stale.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale_after: Option<DateTime<Utc>>,
    /// Whether `stale_after` is at or before the request's now.
    pub is_stale: bool,
    /// Whether it has a `code-block` that is not all whitespace.
    pub has_program: bool,
    /// When a sync retired it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retired_at: Option<DateTime<Utc>>,
}

/// One page of the concept list, in `concept_id` order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ConceptListOutcome {
    pub database: String,
    pub concepts: Vec<ConceptRow>,
    pub has_more: bool,
    /// The cursor for the next page, when there is one.
    pub next_cursor: Option<String>,
}

/// The `match` guards and `given` bindings of a concept list's filters.
struct ListFilter {
    guards: String,
    bindings: Vec<(&'static str, Value)>,
}

/// The guards of `opts` over `$c`/`$cid`, naming only the labels `attrs` says are
/// defined; `now` is the instant `stale` compares with. A filter on an undefined label
/// behaves as if no concept had it: `None` when that matches nothing.
fn list_filter(
    opts: ConceptListOpts,
    attrs: ConceptAttrs,
    now: DateTime<Utc>,
) -> Option<ListFilter> {
    let (mut guards, mut bindings) = (String::new(), Vec::new());
    let mut bind = |var: &'static str, value: String| {
        bindings.push((var, Value::String(value)));
    };
    if let Some(cursor) = opts.cursor {
        bind("cursor", cursor);
        guards.push_str("$cid > $cursor;\n");
    }
    if let Some(bundle) = opts.bundle {
        bind("bundle", bundle);
        guards.push_str(bundle_guard());
    }
    if let Some(concept_type) = opts.concept_type {
        bind("ctype", concept_type);
        guards.push_str("not { not { $c has concept-type $ct; $ct == $ctype; }; };\n");
    }
    if let Some(tag) = opts.tag {
        bind("tag", tag);
        guards.push_str("not { not { $c has tag $tg; $tg == $tag; }; };\n");
    }
    if let Some(tier) = opts.trust_tier {
        let absent_matches = tier == TrustTierFilter::Unverified;
        if attrs.trust_tier {
            bind("tier", tier.as_str().to_string());
            guards.push_str(if absent_matches {
                "not { $c has trust-tier $tt; $tt != $tier; };\n"
            } else {
                "not { not { $c has trust-tier $tt; $tt == $tier; }; };\n"
            });
        } else if !absent_matches {
            return None;
        }
    }
    if let Some(status) = opts.okf_status {
        let absent_matches = status == "stable";
        if attrs.okf_status {
            bind("status", status);
            guards.push_str(if absent_matches {
                "not { $c has okf-status $st; $st != $status; };\n"
            } else {
                "not { not { $c has okf-status $st; $st == $status; }; };\n"
            });
        } else if !absent_matches {
            return None;
        }
    }
    if let Some(stale) = opts.stale {
        if attrs.stale_after {
            bindings.push(("now", Value::Datetime(now.naive_utc())));
            let past = "$c has stale-after $sa; $sa <= $now;";
            guards.push_str(&if stale {
                format!("not {{ not {{ {past} }}; }};\n")
            } else {
                format!("not {{ {past} }};\n")
            });
        } else if stale {
            return None;
        }
    }
    match opts.has_program {
        Some(true) => guards.push_str(&executable_guard()),
        Some(false) => guards.push_str(&no_program_guard()),
        None => {}
    }
    if let Some(retired) = opts.retired {
        if attrs.retired_at {
            guards.push_str(if retired {
                "not { not { $c has retired-at $r; }; };\n"
            } else {
                "not { $c has retired-at $r; };\n"
            });
        } else if retired {
            return None;
        }
    }
    Some(ListFilter { guards, bindings })
}

/// The `fetch` stage of the concept list: the [`row_fields`].
fn row_fetch(attrs: ConceptAttrs) -> String {
    format!("fetch {{\n{}\n}};", row_fields(attrs))
}

/// The `fetch` entries of a [`ConceptRow`] over `$c`, `$cid` and the exact type label
/// `$et`, naming only the labels `attrs` says are defined, with the count of runnable
/// programs rather than their text. [`concept_row`] reads them.
pub(super) fn row_fields(attrs: ConceptAttrs) -> String {
    let optional = [
        (attrs.trust_tier, r#", "trust_tier": $c.trust-tier"#),
        (attrs.okf_status, r#", "okf_status": $c.okf-status"#),
        (attrs.stale_after, r#", "stale_after": $c.stale-after"#),
        (attrs.retired_at, r#", "retired_at": $c.retired-at"#),
    ]
    .into_iter()
    .filter_map(|(defined, entry)| defined.then_some(entry))
    .collect::<String>();
    format!(
        r#"  "id": $cid,
  "entity_type": $et,
  "concept_type": $c.concept-type,
  "title": $c.title,
  "description": $c.description,
  "bundles": [ match $sk isa containment, links (container: $sb, member: $c);
               $sb has bundle-name $sbn; fetch {{ "n": $sbn }}; ],
  "tags": [ $c.tag ],
  "programs": ( match $c has code-block $pcb; $pcb like {NON_BLANK}; return count; ){optional}"#
    )
}

/// A document of [`row_fetch`] as a [`ConceptRow`], `is_stale` judged against `now`.
pub(super) fn concept_row(doc: &Json, now: DateTime<Utc>) -> Result<ConceptRow, RuntimeError> {
    let stale_after = datetime(doc, "stale_after")?;
    Ok(ConceptRow {
        concept_id: required(doc, "id", CONCEPT, Json::as_str)?.to_string(),
        entity_type: required(doc, "entity_type", CONCEPT, Json::as_str)?.to_string(),
        concept_type: optional_str(doc, "concept_type", CONCEPT)?,
        title: optional_str(doc, "title", CONCEPT)?,
        description: optional_str(doc, "description", CONCEPT)?,
        bundles: sorted_list(doc, "bundles", CONCEPT, |b| {
            b.get("n").and_then(Json::as_str)
        })?,
        tags: sorted_list(doc, "tags", CONCEPT, Json::as_str)?,
        trust_tier: optional_str(doc, "trust_tier", CONCEPT)?,
        okf_status: optional_str(doc, "okf_status", CONCEPT)?,
        is_stale: stale_after.is_some_and(|at| at <= now),
        stale_after,
        has_program: required(doc, "programs", CONCEPT, Json::as_u64)? > 0,
        retired_at: datetime(doc, "retired_at")?,
    })
}

/// A refusal of the concept read's own query: an internal error, since the caller
/// sent no query.
fn refused_read(err: typedb_driver::Error) -> RuntimeError {
    RuntimeError::internal("the concept read query failed", err)
}

#[cfg(feature = "cyber")]
impl Database {
    /// The list rows of the concepts `ids`, read on `reader` in one round trip and
    /// keyed by concept id, `is_stale` judged against `now`; an id no concept has is
    /// left out.
    pub(crate) async fn concept_rows_on(
        &self,
        reader: &gecko_engine::db::TransactionReader,
        attrs: ConceptAttrs,
        ids: &std::collections::BTreeSet<String>,
        now: DateTime<Utc>,
    ) -> Result<std::collections::BTreeMap<String, ConceptRow>, RuntimeError> {
        use gecko_extension_api::{GraphReader, GraphValue};
        let rows: Vec<Vec<GraphValue>> = ids
            .iter()
            .map(|id| vec![GraphValue::String(id.clone())])
            .collect();
        let docs = reader
            .read_rows(
                &format!(
                    "given $id: string;\n\
                     match $c isa concept, has concept-id $cid; $cid == $id;\n\
                     $c isa! $t; let $et = label($t);\n{}",
                    row_fetch(attrs)
                ),
                &["id".to_string()],
                &rows,
            )
            .await
            .map_err(|e| self.read_error(e, "reading the detection rules"))?;
        docs.iter()
            .map(|doc| {
                let row = concept_row(doc, now)?;
                Ok((row.concept_id.clone(), row))
            })
            .collect()
    }
}

impl Database {
    /// A failed concept read over `db`: a lost connection as such, anything else an
    /// internal error, since the caller sent no query.
    pub(crate) fn concept_read_error(
        &self,
        db: &TypeDbRouter,
        err: typedb_driver::Error,
    ) -> RuntimeError {
        self.inner
            .request_error(db, Some("reading concepts"), err, refused_read)
    }

    /// One page of concepts (`concept` and its subtypes), in `concept_id` order,
    /// filtered by `opts`; each row has its OKF fields and no body or code.
    pub async fn concept_list(
        &self,
        opts: ConceptListOpts,
    ) -> Result<ConceptListOutcome, RuntimeError> {
        for (field, value) in [
            ("cursor", &opts.cursor),
            ("bundle", &opts.bundle),
            ("type", &opts.concept_type),
            ("tag", &opts.tag),
            ("okf_status", &opts.okf_status),
        ] {
            if let Some(value) = value {
                non_blank(field, value)?;
            }
        }
        let limit = opts.limit.map_or(DEFAULT_CONCEPT_PAGE, NonZeroUsize::get);
        at_most("limit", limit, MAX_CONCEPT_PAGE)?;

        let now = Utc::now();
        let mut db = self.inner.router(&self.name);
        let attrs = ConceptAttrs::read(&self.inner, &mut db).await?;
        let empty = ConceptListOutcome {
            database: self.name.clone(),
            concepts: Vec::new(),
            has_more: false,
            next_cursor: None,
        };
        let Some(filter) = list_filter(opts, attrs, now) else {
            return Ok(empty);
        };
        let (preamble, given) = given_row(filter.bindings)?;
        // `limit` is a validated integer; TypeQL takes it inline. One row past the
        // page says whether more follow.
        let tql = format!(
            "{preamble}match $c isa concept, has concept-id $cid;\n{}\
             $c isa! $t; let $et = label($t);\n\
             sort $cid asc; limit {};\n{}",
            filter.guards,
            limit + 1,
            row_fetch(attrs)
        );

        let open = self.open_query_on(db, &tql, given, refused_read).await?;
        if !open.answer.is_document_stream() {
            return Err(RuntimeError::Internal {
                message: "the concept list query returned no document stream".to_string(),
                source: None,
            });
        }
        let mut concepts = Vec::new();
        let read = drain_limited(
            open.answer.into_documents(),
            Some(limit),
            |e| self.concept_read_error(&open.db, e),
            |doc| {
                concepts.push(concept_row(&document_json(doc)?, now)?);
                Ok(())
            },
        )
        .await?;
        let next_cursor = if read.truncated {
            concepts.last().map(|c| c.concept_id.clone())
        } else {
            None
        };
        Ok(ConceptListOutcome {
            concepts,
            has_more: read.truncated,
            next_cursor,
            ..empty
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ops::lifecycle::tests::assert_shape;
    use serde_json::json;

    fn current() -> ConceptAttrs {
        ConceptAttrs::from_schema(gecko_engine::db::CORE_SCHEMA)
    }

    fn pre_o2() -> ConceptAttrs {
        ConceptAttrs::from_schema(include_str!(
            "../../../tests/fixtures/core_schema_pre_o2.tql"
        ))
    }

    fn filter(opts: ConceptListOpts, attrs: ConceptAttrs) -> Option<ListFilter> {
        list_filter(opts, attrs, Utc::now())
    }

    #[test]
    fn undefined_labels_filter_as_absent() {
        let old = pre_o2();
        let tier = |t| ConceptListOpts {
            trust_tier: Some(t),
            ..ConceptListOpts::default()
        };
        let all = filter(tier(TrustTierFilter::Unverified), old).expect("matches all");
        assert!(all.guards.is_empty() && all.bindings.is_empty());
        assert!(filter(tier(TrustTierFilter::HumanReviewed), old).is_none());
        let status = |s: &str| ConceptListOpts {
            okf_status: Some(s.into()),
            ..ConceptListOpts::default()
        };
        assert!(filter(status("stable"), old).unwrap().guards.is_empty());
        assert!(filter(status("draft"), old).is_none());
        let stale = |s| ConceptListOpts {
            stale: Some(s),
            ..ConceptListOpts::default()
        };
        assert!(filter(stale(false), old).unwrap().guards.is_empty());
        assert!(filter(stale(true), old).is_none());
        let retired = |r| ConceptListOpts {
            retired: Some(r),
            ..ConceptListOpts::default()
        };
        let no_retired = ConceptAttrs {
            retired_at: false,
            ..current()
        };
        assert!(
            filter(retired(false), no_retired)
                .unwrap()
                .guards
                .is_empty()
        );
        assert!(filter(retired(true), no_retired).is_none());
    }

    #[test]
    fn filters_bind_values_and_guard_existence() {
        let f = filter(
            ConceptListOpts {
                bundle: Some("b".into()),
                concept_type: Some("t".into()),
                tag: Some("g".into()),
                okf_status: Some("draft".into()),
                trust_tier: Some(TrustTierFilter::MachineConfirmed),
                stale: Some(true),
                cursor: Some("c".into()),
                ..ConceptListOpts::default()
            },
            current(),
        )
        .unwrap();
        let vars: Vec<&str> = f.bindings.iter().map(|(v, _)| *v).collect();
        assert_eq!(
            vars,
            ["cursor", "bundle", "ctype", "tag", "tier", "status", "now"]
        );
        for value in ["\"b\"", "\"t\"", "\"g\"", "\"draft\"", "machine-confirmed"] {
            assert!(!f.guards.contains(value), "inlined {value}: {}", f.guards);
        }
        assert_eq!(f.guards.matches("not { not {").count(), 6, "{}", f.guards);
    }

    #[test]
    fn row_fetch_names_only_defined_labels() {
        let now = row_fetch(current());
        for label in ["trust-tier", "okf-status", "stale-after", "retired-at"] {
            assert!(now.contains(label), "{label}: {now}");
        }
        assert!(!now.contains("$c.body") && !now.contains("[ $c.code-block ]"));
        let old = row_fetch(pre_o2());
        for label in ["trust-tier", "okf-status", "stale-after"] {
            assert!(!old.contains(label), "{label}: {old}");
        }
    }

    #[test]
    fn concept_row_reads_a_document() {
        let now: DateTime<Utc> = "2026-12-04T00:00:00Z".parse().unwrap();
        let row = concept_row(
            &json!({
                "id": "notes/a", "entity_type": "concept", "concept_type": "note",
                "title": null, "bundles": [{ "n": "b" }, { "n": "a" }], "tags": ["y", "x"],
                "programs": 2, "stale_after": "2026-12-04T00:00:00", "retired_at": null
            }),
            now,
        )
        .unwrap();
        assert_eq!(row.bundles, ["a", "b"]);
        assert_eq!(row.tags, ["x", "y"]);
        assert!(row.has_program && row.is_stale);
        assert_eq!(row.stale_after, Some(now));
        for bad in [
            json!({ "entity_type": "concept", "programs": 0 }),
            json!({ "id": "a", "programs": 0 }),
            json!({ "id": "a", "entity_type": "concept" }),
            json!({ "id": "a", "entity_type": "concept", "programs": 0, "tags": "x" }),
        ] {
            assert!(
                matches!(concept_row(&bad, now), Err(RuntimeError::Internal { .. })),
                "{bad}"
            );
        }
    }

    #[test]
    fn trust_tier_filter_reads_the_kebab_values() {
        for t in [
            TrustTierFilter::Unverified,
            TrustTierFilter::MachineConfirmed,
            TrustTierFilter::HumanReviewed,
        ] {
            assert_eq!(serde_json::to_value(t).unwrap(), json!(t.as_str()));
        }
        assert!(serde_json::from_value::<TrustTierFilter>(json!("trusted")).is_err());
    }

    #[test]
    fn list_outcome_shape() {
        let row = ConceptRow {
            concept_id: "notes/a".into(),
            entity_type: "concept".into(),
            concept_type: None,
            title: None,
            description: None,
            bundles: vec![],
            tags: vec![],
            trust_tier: None,
            okf_status: None,
            stale_after: None,
            is_stale: false,
            has_program: false,
            retired_at: None,
        };
        assert_shape(
            &ConceptListOutcome {
                database: "db".into(),
                concepts: vec![row],
                has_more: false,
                next_cursor: None,
            },
            json!({
                "database": "db",
                "concepts": [{
                    "concept_id": "notes/a", "entity_type": "concept", "bundles": [],
                    "tags": [], "is_stale": false, "has_program": false
                }],
                "has_more": false,
                "next_cursor": null
            }),
        );
    }

    #[tokio::test]
    async fn concept_list_refuses_bad_input_before_io() {
        let db =
            crate::tests::runtime_at("127.0.0.1:1", crate::GeckoConfig::default()).database("x");
        let field = |r: Result<ConceptListOutcome, RuntimeError>| match r {
            Err(RuntimeError::InvalidInput { field, .. }) => field,
            other => panic!("expected InvalidInput, got {other:?}"),
        };
        let blank = || Some(" ".to_string());
        for (opts, name) in [
            (
                ConceptListOpts {
                    cursor: blank(),
                    ..ConceptListOpts::default()
                },
                "cursor",
            ),
            (
                ConceptListOpts {
                    bundle: blank(),
                    ..ConceptListOpts::default()
                },
                "bundle",
            ),
            (
                ConceptListOpts {
                    concept_type: blank(),
                    ..ConceptListOpts::default()
                },
                "type",
            ),
            (
                ConceptListOpts {
                    tag: blank(),
                    ..ConceptListOpts::default()
                },
                "tag",
            ),
            (
                ConceptListOpts {
                    okf_status: blank(),
                    ..ConceptListOpts::default()
                },
                "okf_status",
            ),
            (
                ConceptListOpts {
                    limit: NonZeroUsize::new(MAX_CONCEPT_PAGE + 1),
                    ..ConceptListOpts::default()
                },
                "limit",
            ),
        ] {
            assert_eq!(field(db.concept_list(opts).await), name);
        }
        let err = db
            .concept_list(ConceptListOpts {
                limit: NonZeroUsize::new(MAX_CONCEPT_PAGE),
                ..ConceptListOpts::default()
            })
            .await
            .unwrap_err();
        assert_eq!(
            err.to_envelope().code,
            crate::ErrorCode::TypedbUnreachable,
            "{err:?}"
        );
    }
}
