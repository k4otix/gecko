//! Present-state recall through TypeDB's native vector search
//! (`cosine_similarity_search` over the `@index(hnsw:cosine)` `belief-embedding`).
//!
//! Every query matches only beliefs whose `embedding-model` is the recalling
//! embedder's, passes them through `gate`, and fetches each one's
//! `retrieval-score`, from which the reader adds a bounded boost to the similarity it
//! orders by.
//!
//! - [`RecallMode::Ladder`] runs a threshold ladder in one read transaction, each rung
//!   one gated query, until a rung yields `k` distinct beliefs.
//! - [`RecallMode::TopK`] runs one query that puts `sort $s desc; limit k;` behind the
//!   search, the shape the server answers with banded top-k.

use gecko_extension_api::{ActorId, DateTime, GraphValue};

use crate::tql::Params;

/// The floor for the candle `bge-large` model: the lowest similarity worth returning,
/// which doubles as the "nothing relevant" signal. 0.55 sits between the off-topic and
/// relevant top-1 similarities `bge-large` produced over a security corpus.
pub const CANDLE_FLOOR: f64 = 0.55;

/// The floor for the deterministic stub embedder, whose similarities carry no meaning:
/// every gated belief is a candidate.
pub const STUB_FLOOR: f64 = -1.0;

/// The first rung of the ladder, in hundredths.
const LADDER_TOP: i32 = 80;
/// The gap between rungs, in hundredths.
const LADDER_STEP: i32 = 5;

/// Which query shape serves present-state recall.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecallMode {
    /// A threshold ladder from 0.80 down to the floor in one read transaction.
    Ladder,
    /// One `sort $s desc; limit k;` query over the floor.
    TopK,
}

impl RecallMode {
    /// The mode named `name` (`ladder` or `topk`), or `None` for another name.
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "ladder" => Some(Self::Ladder),
            "topk" => Some(Self::TopK),
            _ => None,
        }
    }

    /// The mode's canonical name (`ladder` or `topk`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ladder => "ladder",
            Self::TopK => "topk",
        }
    }
}

/// How present-state recall asks TypeDB's vector search: the query shape and the
/// lowest similarity it returns.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct VectorRecall {
    /// The query shape.
    pub mode: RecallMode,
    /// The lowest similarity returned, in `-1.0..=1.0`.
    pub floor: f64,
}

impl VectorRecall {
    /// `mode` over `floor`, or `None` when `floor` is NaN or outside `-1.0..=1.0`.
    pub fn new(mode: RecallMode, floor: f64) -> Option<Self> {
        (-1.0..=1.0)
            .contains(&floor)
            .then_some(Self { mode, floor })
    }
}

impl Default for VectorRecall {
    /// The ladder at [`STUB_FLOOR`].
    fn default() -> Self {
        Self {
            mode: RecallMode::Ladder,
            floor: STUB_FLOOR,
        }
    }
}

/// The rung thresholds, descending: every `LADDER_STEP` from `LADDER_TOP` that is
/// above `floor`, then `floor` itself.
pub(crate) fn ladder_thresholds(floor: f64) -> Vec<f64> {
    let mut rungs = Vec::new();
    let mut t = LADDER_TOP;
    while f64::from(t) / 100.0 > floor + 1e-9 {
        rungs.push(f64::from(t) / 100.0);
        t -= LADDER_STEP;
    }
    rungs.push(floor);
    rungs
}

/// A TypeQL double literal for `t`.
fn literal(t: f64) -> String {
    format!("{t:.4}")
}

/// The gated, model-matched search at similarity `threshold`. With `top_k` the query
/// ends in `sort $s desc; limit k;`: the similarity is the only search, the first sort
/// key and descending, and `threshold` is a literal, the shape the server rewrites
/// into banded top-k.
pub(crate) fn search_query(threshold: f64, top_k: Option<usize>) -> String {
    let limit = top_k
        .map(|k| format!("\nsort $s desc; limit {k};"))
        .unwrap_or_default();
    format!(
        "match let $e, $s in cosine_similarity_search(belief-embedding, $q, {});
      $b isa belief, has belief-embedding $e, has embedding-model $m, has concept-id $bc;
      $m == $model;
      true == gate($b, $aid, $now);
      let $act in retrieval-score($b, $now);{limit}
fetch {{ \"id\": $bc, \"title\": $b.title, \"act\": $act, \"la\": $b.last-access, \"sim\": $s }};",
        literal(threshold)
    )
}

/// The `given` stage of a search query and the row that fills it.
fn search_given(
    query: &[f32],
    model: &str,
    actor: &ActorId,
    now: DateTime,
) -> (String, Vec<String>, Vec<GraphValue>) {
    let mut p = Params::new();
    p.vector("q", query.to_vec());
    p.s("model", model);
    p.s("aid", actor.0.clone());
    p.dt("now", now);
    p.read("")
}

/// The queries `recall` runs for `k` beliefs, each with the `given` stage prepended,
/// in the order they run, with the `given` variables and row they share.
pub(crate) fn queries(
    recall: VectorRecall,
    k: usize,
    query: &[f32],
    model: &str,
    actor: &ActorId,
    now: DateTime,
) -> (Vec<String>, Vec<String>, Vec<GraphValue>) {
    let (given, vars, row) = search_given(query, model, actor, now);
    let qs = match recall.mode {
        RecallMode::Ladder => ladder_thresholds(recall.floor)
            .into_iter()
            .map(|t| format!("{given}{}", search_query(t, None)))
            .collect(),
        RecallMode::TopK => vec![format!("{given}{}", search_query(recall.floor, Some(k)))],
    };
    (qs, vars, row)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn now() -> DateTime {
        chrono::Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap()
    }

    fn recall(mode: RecallMode, floor: f64) -> VectorRecall {
        VectorRecall::new(mode, floor).unwrap()
    }

    #[test]
    fn the_ladder_steps_down_from_0_80_to_the_floor() {
        assert_eq!(
            ladder_thresholds(0.55),
            vec![0.80, 0.75, 0.70, 0.65, 0.60, 0.55]
        );
        assert_eq!(ladder_thresholds(0.62), vec![0.80, 0.75, 0.70, 0.65, 0.62]);
        assert_eq!(ladder_thresholds(0.80), vec![0.80]);
        assert_eq!(ladder_thresholds(0.9), vec![0.9]);
        assert_eq!(ladder_thresholds(STUB_FLOOR).last(), Some(&-1.0));
    }

    #[test]
    fn the_ladder_rungs_have_no_sort_or_limit() {
        let (qs, vars, row) = queries(
            recall(RecallMode::Ladder, 0.6),
            10,
            &[1.0, 0.0],
            "m@1",
            &ActorId::new("a"),
            now(),
        );
        assert_eq!(qs.len(), 5);
        assert_eq!(vars, ["q", "model", "aid", "now"]);
        assert_eq!(row.len(), 4);
        assert_eq!(row[1], GraphValue::String("m@1".into()));
        for (q, t) in qs
            .iter()
            .zip(["0.8000", "0.7500", "0.7000", "0.6500", "0.6000"])
        {
            assert!(q.starts_with(
                "given $q: vector(2, \"float32\"), $model: string, $aid: string, $now: datetime;"
            ));
            assert!(q.contains(&format!(
                "cosine_similarity_search(belief-embedding, $q, {t})"
            )));
            assert!(q.contains("has embedding-model $m,"), "{q}");
            assert!(q.contains("$m == $model;"), "{q}");
            assert!(!q.contains("sort") && !q.contains("limit"), "{q}");
        }
    }

    #[test]
    fn the_topk_query_has_the_shape_the_server_rewrites() {
        let (qs, _, _) = queries(
            recall(RecallMode::TopK, 0.55),
            7,
            &[1.0, 0.0],
            "m@1",
            &ActorId::new("a"),
            now(),
        );
        assert_eq!(qs.len(), 1);
        let q = &qs[0];
        // One search, over a literal floor, then the similarity as the first sort key,
        // descending, then a limit, all before the fetch.
        assert_eq!(q.matches("cosine_similarity_search").count(), 1);
        assert!(q.contains("belief-embedding, $q, 0.5500)"));
        assert!(q.contains("$m == $model;"), "{q}");
        let sort = q.find("sort $s desc; limit 7;").expect("sort and limit");
        assert!(q.find("let $act").unwrap() < sort);
        assert!(sort < q.find("fetch").unwrap());
        assert_eq!(q.matches("sort").count(), 1);
    }

    #[test]
    fn a_negative_floor_is_a_valid_literal() {
        assert!(search_query(STUB_FLOOR, Some(3)).contains("$q, -1.0000)"));
    }

    #[test]
    fn modes_parse_by_name_and_a_bad_floor_is_refused() {
        assert_eq!(RecallMode::parse("ladder"), Some(RecallMode::Ladder));
        assert_eq!(RecallMode::parse("topk"), Some(RecallMode::TopK));
        assert_eq!(RecallMode::parse("off"), None);
        assert_eq!(
            VectorRecall::new(RecallMode::TopK, -1.0),
            Some(VectorRecall {
                mode: RecallMode::TopK,
                floor: -1.0
            })
        );
        assert!(VectorRecall::new(RecallMode::Ladder, 1.0).is_some());
        assert_eq!(VectorRecall::new(RecallMode::Ladder, 1.5), None);
        assert_eq!(VectorRecall::new(RecallMode::Ladder, -1.01), None);
        assert_eq!(VectorRecall::new(RecallMode::Ladder, f64::NAN), None);
        assert_eq!(
            VectorRecall::default(),
            VectorRecall {
                mode: RecallMode::Ladder,
                floor: STUB_FLOOR
            }
        );
    }
}
