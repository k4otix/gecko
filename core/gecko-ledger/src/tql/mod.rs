//! The ledger's TypeQL, one file per area. Every value travels as a typed parameter; the
//! only text a builder puts together is structure, such as how many sources a derivation
//! has.

use gecko_extension_api::{DateTime, GraphReader, GraphValue, GraphWrite};
use serde_json::Value;

use crate::Result;

pub(crate) mod edges;
pub(crate) mod end;
pub(crate) mod head;
pub(crate) mod index;
pub(crate) mod items;
pub(crate) mod links;
pub(crate) mod reads;
pub(crate) mod recall;
pub(crate) mod run;
pub(crate) mod undermined;

/// The match clause requiring item `var` to be visible to the actor in parameter `$aid`.
/// Each use in one query needs its own `tag`.
pub(crate) fn visible_to_actor(var: &str, tag: &str) -> String {
    gecko_extension_api::visibility::visible_to_actor(var, tag, "aid")
}

/// Collects a query's parameters, keeping their declarations, names and values in step.
#[derive(Default)]
pub(crate) struct Params {
    names: Vec<String>,
    decls: Vec<String>,
    row: Vec<GraphValue>,
}

impl Params {
    fn add(mut self, name: &str, ty: &str, value: GraphValue) -> Self {
        self.names.push(name.to_string());
        self.decls.push(format!("${name}: {ty}"));
        self.row.push(value);
        self
    }

    pub(crate) fn string(self, name: &str, value: impl Into<String>) -> Self {
        self.add(name, "string", GraphValue::String(value.into()))
    }

    pub(crate) fn datetime(self, name: &str, value: DateTime) -> Self {
        self.add(name, "datetime", GraphValue::Datetime(value))
    }

    /// The write stamp of the batch.
    pub(crate) fn stamp(self, name: &str) -> Self {
        self.add(name, "datetime", GraphValue::WriteStamp)
    }

    pub(crate) fn double(self, name: &str, value: f64) -> Self {
        self.add(name, "double", GraphValue::Double(value))
    }

    pub(crate) fn integer(self, name: &str, value: i64) -> Self {
        self.add(name, "integer", GraphValue::Long(value))
    }

    /// A value whose type only its variant tells.
    pub(crate) fn value(self, name: &str, value: GraphValue) -> Self {
        let ty = match &value {
            GraphValue::String(_) => "string",
            GraphValue::Datetime(_) | GraphValue::WriteStamp => "datetime",
            GraphValue::Double(_) => "double",
            GraphValue::Long(_) => "integer",
            GraphValue::Boolean(_) => "boolean",
            GraphValue::Vector(vector) => return self.vector(name, vector.clone()),
        };
        self.add(name, ty, value)
    }

    pub(crate) fn vector(self, name: &str, value: Vec<f32>) -> Self {
        let ty = format!("vector({}, \"float32\")", value.len());
        self.add(name, &ty, GraphValue::Vector(value))
    }

    /// A stage that keeps one row of `var` and every parameter, which a `select` would drop.
    pub(crate) fn distinct(&self, var: &str) -> String {
        let kept: String = self.names.iter().map(|name| format!(", ${name}")).collect();
        format!("select {var}{kept};\ndistinct;\n")
    }

    /// The query of `body` behind the declarations of every parameter.
    fn query(&self, body: &str) -> String {
        if self.decls.is_empty() {
            body.to_string()
        } else {
            format!("given {};\n{body}", self.decls.join(", "))
        }
    }

    pub(crate) fn write(self, body: &str) -> GraphWrite {
        GraphWrite::single(self.query(body), self.names, self.row)
    }

    pub(crate) fn read(self, body: &str) -> Read {
        Read {
            query: self.query(body),
            rows: vec![self.row],
            vars: self.names,
        }
    }

    /// A read whose `body` calls `functions`, which the query itself declares.
    pub(crate) fn read_with(self, functions: &str, body: &str) -> Read {
        let read = self.read(body);
        Read {
            query: format!("{functions}{}", read.query),
            ..read
        }
    }

    /// A read that runs `body` once for each of `values`, bound to the string parameter
    /// `name`. Its documents come in no order.
    pub(crate) fn read_each(
        self,
        name: &str,
        values: impl IntoIterator<Item = String>,
        body: &str,
    ) -> Read {
        let shared = self.row.clone();
        let read = self.string(name, "").read(body);
        let rows = values
            .into_iter()
            .map(|value| {
                let mut row = shared.clone();
                row.push(GraphValue::String(value));
                row
            })
            .collect();
        Read { rows, ..read }
    }
}

/// A read query with its parameters.
pub(crate) struct Read {
    query: String,
    vars: Vec<String>,
    rows: Vec<Vec<GraphValue>>,
}

impl Read {
    pub(crate) async fn run(&self, reader: &(impl GraphReader + ?Sized)) -> Result<Vec<Value>> {
        match self.rows.as_slice() {
            [row] => reader.read(&self.query, &self.vars, row).await,
            rows => reader.read_rows(&self.query, &self.vars, rows).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::num::NonZeroUsize;

    use gecko_extension_api::ledger::{Audience, Method};
    use gecko_extension_api::{ActorId, BitemporalPoint, MemId};

    use super::*;
    use crate::embed::{DIM, Embedding};
    use crate::reads::{AnomalyQuery, BeliefQuery, DiffPoint};
    use crate::tql::recall::Filter;

    fn dt(s: &str) -> DateTime {
        s.parse().unwrap()
    }

    #[test]
    fn by_method_uses_negation_for_two_of_three_methods() {
        let (_, all) = reads::by_method(Params::default(), &Method::ALL);
        assert!(all.is_empty(), "{all}");

        let (params, two) = reads::by_method(
            Params::default(),
            &[Method::HumanAssertion, Method::ExternalTool],
        );
        assert_eq!(two, "not { $b has method == $method0; };\n  ");
        assert_eq!(
            params.row,
            vec![GraphValue::String(Method::LlmSynthesis.as_str().into())]
        );

        let (params, one) = reads::by_method(Params::default(), &[Method::HumanAssertion]);
        assert_eq!(one, "$b has method == $method0;\n  ");
        assert_eq!(
            params.row,
            vec![GraphValue::String(Method::HumanAssertion.as_str().into())]
        );
    }

    #[test]
    fn derivation_ops_batches_extra_sources_into_second_op() {
        let id = MemId::new("mem/bel/1");
        assert!(items::derivation_ops(&id, &[]).is_empty());

        let one = items::derivation_ops(&id, &[MemId::new("mem/ep/1")]);
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].rows.len(), 1);
        assert!(
            one[0]
                .query
                .contains("insert derivation (derived: $x, source: $s);")
        );

        let many = items::derivation_ops(
            &id,
            &[
                MemId::new("mem/ep/1"),
                MemId::new("mem/ep/2"),
                MemId::new("mem/ep/3"),
            ],
        );
        assert_eq!(many.len(), 2);
        assert_eq!(many[0].rows.len(), 1);
        assert_eq!(many[1].rows.len(), 2);
        assert!(many[1].query.contains("insert $d links (source: $s);"));
    }

    #[test]
    fn diff_held_read_deduplicates_stage_one_preserving_given_params() {
        let actor = ActorId::new("a");
        let before = DiffPoint {
            world: dt("2026-03-01T00:00:00Z"),
            recorded: Some(dt("2026-03-01T00:00:00Z")),
        };
        let after = DiffPoint {
            world: dt("2026-03-02T00:00:00Z"),
            recorded: None,
        };
        let dated = reads::diff::held_read(&actor, &before, &after, &before);
        assert!(
            dated.query.contains("select $b, $aid, $t, $c;\ndistinct;"),
            "{}",
            dated.query
        );
        let present = reads::diff::held_read(&actor, &before, &after, &after);
        assert!(
            present.query.contains("select $b, $aid, $t;\ndistinct;"),
            "{}",
            present.query
        );
    }

    #[test]
    fn page_read_omits_redundant_visibility_clause() {
        let actor = ActorId::new("alice");
        let now = dt("2026-03-01T00:00:00Z");
        let visibility_clause = visible_to_actor("$b", "b");

        let team = reads::list::page_read(
            &actor,
            now,
            &BeliefQuery {
                visibility: Some(Audience::Team),
                ..BeliefQuery::default()
            },
            &Method::ALL,
            10,
        );
        assert!(!team.query.contains(&visibility_clause), "{}", team.query);
        assert!(!team.vars.iter().any(|v| v == "aid"), "{:?}", team.vars);

        let own = reads::list::page_read(
            &actor,
            now,
            &BeliefQuery {
                owner: Some(actor.clone()),
                ..BeliefQuery::default()
            },
            &Method::ALL,
            10,
        );
        assert!(!own.query.contains(&visibility_clause), "{}", own.query);
        assert!(!own.vars.iter().any(|v| v == "aid"), "{:?}", own.vars);

        let private_other = reads::list::page_read(
            &actor,
            now,
            &BeliefQuery {
                visibility: Some(Audience::Private),
                ..BeliefQuery::default()
            },
            &Method::ALL,
            10,
        );
        assert!(private_other.vars.iter().any(|v| v == "aid"));
        assert!(
            private_other.query.contains(&visibility_clause),
            "{}",
            private_other.query
        );
    }

    /// catches: a visibility check for each of all beliefs, which costs more than the rest of
    /// the scan.
    #[test]
    fn a_scan_of_all_beliefs_leaves_visibility_to_a_read_of_its_own() {
        let query = Embedding {
            vector: vec![0.0; DIM],
            model: "m".into(),
        };
        for scan in [
            recall::similar_read(&query, 0.5),
            recall::holding_read(dt("2026-03-01T00:00:00Z")),
        ] {
            assert!(!scan.query.contains("ownership"), "{}", scan.query);
        }
    }

    /// catches: every belief asked for the messages it cites, and a parameter that the `select`
    /// drops.
    #[test]
    fn a_page_of_citing_beliefs_starts_from_the_messages() {
        let now = dt("2026-03-01T00:00:00Z");
        let query = BeliefQuery {
            cites: Some(crate::reads::Cited::Episode),
            as_of: Some(now),
            ..BeliefQuery::default()
        };
        let page = reads::list::page_read(&ActorId::new("a"), now, &query, &Method::ALL, 10);
        let body = page.query.split_once("match\n").expect("a match").1;
        assert!(body.trim_start().starts_with("$ci isa! episode;"), "{body}");
        assert!(body.contains("select $b, $aid, $t;\ndistinct;"), "{body}");
    }

    #[test]
    fn out_of_scope_filters_use_concrete_relation_negations() {
        let actor = ActorId::new("alice");
        let now = dt("2026-03-01T00:00:00Z");
        let outside = BTreeSet::from(["ext-edge".to_owned(), "other-edge".to_owned()]);
        let filter = Filter {
            actor: &actor,
            at: BitemporalPoint::AsOf { valid_at: now },
            methods: &Method::ALL,
            edge_kind: None,
            outside: &outside,
            uncontested: false,
        };
        let ids = [MemId::new("mem/bel/1")];
        let passing = recall::passing_read(&filter, &ids);
        assert!(
            passing
                .query
                .contains("not { $o0 isa! ext-edge, links ($b); };")
        );
        assert!(
            passing
                .query
                .contains("not { $o1 isa! other-edge, links ($b); };")
        );
        assert!(!passing.query.contains("label($ot)"));

        let anomalies = reads::anomalies::page_read(
            &actor,
            now,
            &AnomalyQuery {
                status: None,
                known_at: None,
                limit: NonZeroUsize::new(10).unwrap(),
                cursor: None,
            },
            &outside,
            10,
        );
        assert!(anomalies.query.contains("$oe0 isa! ext-edge, links ($o0);"));
        assert!(
            anomalies
                .query
                .contains("$oe1 isa! other-edge, links ($o1);")
        );
        assert!(!anomalies.query.contains("label($ot)"));
    }

    #[test]
    fn index_ops_batch_rows_into_one_write() {
        let now = dt("2026-03-01T00:00:00Z");
        let batch = vec![
            (
                MemId::new("mem/bel/1"),
                Embedding {
                    vector: vec![0.0; DIM],
                    model: "m".into(),
                },
            ),
            (
                MemId::new("mem/bel/2"),
                Embedding {
                    vector: vec![1.0; DIM],
                    model: "m".into(),
                },
            ),
        ];
        let embed = index::embed_op(batch, now);
        assert_eq!(embed.rows.len(), 2);

        let prune = index::prune_op(&[MemId::new("mem/bel/1"), MemId::new("mem/bel/2")], now);
        assert_eq!(prune.rows.len(), 2);
    }
}
