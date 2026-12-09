//! The end-of-sequence read checks: every holds-at, as-of, diff and visibility path
//! against the model, for each actor, at probe times drawn from the sequence.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroUsize;

use gecko_extension_api::{
    ActorId, EpistemicError, EpistemicReader, GraphReader, GraphValue, KnowledgeChange,
    ProvenanceSource, RunContext,
};
use mem_gecko::reads::{self, BeliefQuery, DiffQuery, ReadScope};
use serde_json::Value;

use crate::harness::{Db, IdMap, dt};
use crate::model::{FRESH, ItemRef, Lineage, Mode, Model, T, WritePolicy};
use crate::ops::WRITERS;

/// Every read's result in model indices, keyed by read, actor and probe.
pub type ReadDigest = BTreeMap<String, Vec<usize>>;

/// The most world times probed per case.
const PROBE_CAP: usize = 12;
/// The most system times probed per case, besides `now`.
const STAMP_CAP: usize = 6;

/// A mismatch, or a read that failed.
pub enum ReadError {
    Mismatch(String),
    Db(EpistemicError),
}

impl From<EpistemicError> for ReadError {
    fn from(e: EpistemicError) -> Self {
        ReadError::Db(e)
    }
}

type R<X> = Result<X, ReadError>;

fn actors() -> Vec<&'static str> {
    let mut a = WRITERS.to_vec();
    a.push(FRESH);
    a
}

/// `n` items of `xs`, evenly spaced, keeping the first and last.
fn spread<X: Copy>(xs: &[X], n: usize) -> Vec<X> {
    if xs.len() <= n {
        return xs.to_vec();
    }
    if n < 2 {
        return xs.iter().take(n).copied().collect();
    }
    (0..n).map(|i| xs[i * (xs.len() - 1) / (n - 1)]).collect()
}

/// The world times to probe: every row bound, world-change time and stamp, then
/// their ±1 s neighbours, down to `cap` with the bounds kept first.
pub fn probe_times(model: &Model, stamps: &[T], cap: usize) -> Vec<T> {
    let mut bounds: BTreeSet<T> = stamps.iter().copied().collect();
    for b in &model.beliefs {
        for r in &b.rows {
            bounds.insert(r.valid_from);
            bounds.extend(r.valid_to);
        }
        if let Lineage::Superseded {
            mode: Mode::WorldChange { eff },
            ..
        } = b.lineage
        {
            bounds.insert(eff);
        }
    }
    let bounds: Vec<T> = bounds.into_iter().collect();
    let mut out: BTreeSet<T> = spread(&bounds, cap).into_iter().collect();
    let one = chrono::Duration::seconds(1);
    for b in &bounds {
        for n in [*b - one, *b + one] {
            if out.len() >= cap {
                break;
            }
            out.insert(n);
        }
    }
    out.into_iter().collect()
}

fn ids_of(docs: &[Value], ids: &IdMap, key: &str) -> BTreeSet<usize> {
    docs.iter()
        .filter_map(|d| d[key].as_str().and_then(|id| ids.belief_index(id)))
        .collect()
}

fn check<X: PartialEq + std::fmt::Debug>(what: &str, got: X, want: X) -> R<()> {
    if got == want {
        Ok(())
    } else {
        Err(ReadError::Mismatch(format!(
            "{what}: got {got:?}, the model expected {want:?}"
        )))
    }
}

fn dtv(t: T) -> GraphValue {
    GraphValue::Datetime(t)
}

/// The rows a batched read returned for one given row, by its fetched `vt`/`tt`/`aid`.
fn key(d: &Value) -> (Option<T>, Option<T>, Option<String>) {
    (
        dt(&d["vt"]),
        dt(&d["tt"]),
        d["aid"].as_str().map(String::from),
    )
}

fn ctx(actor: &str, now: T) -> RunContext {
    RunContext::new(ActorId::new(actor), ProvenanceSource::Manual, now)
}

/// Runs every holds-at, as-of, diff and visibility check; `now` is after every
/// committed stamp.
pub async fn end_reads(db: &Db, model: &Model, ids: &IdMap, stamps: &[T], now: T) -> R<ReadDigest> {
    let store = db.store();
    let mut digest = ReadDigest::new();
    let mut sorted: Vec<T> = stamps.to_vec();
    sorted.sort();
    sorted.dedup();
    let vts = probe_times(model, stamps, PROBE_CAP);
    let mut ss = spread(&sorted, STAMP_CAP);
    ss.push(now);
    let pairs: Vec<(T, T)> = vts
        .iter()
        .flat_map(|&vt| ss.iter().map(move |&s| (vt, s)))
        .collect();
    let nb = model.beliefs.len();

    // Ungated functions, batched.
    let vt_rows: Vec<Vec<GraphValue>> = vts.iter().map(|&v| vec![dtv(v)]).collect();
    let docs = store
        .read_rows(
            "given $vt: datetime; match let $b in believed-at($vt); $b has concept-id $id;
             fetch { \"id\": $id, \"vt\": $vt };",
            &["vt".into()],
            &vt_rows,
        )
        .await?;
    for &vt in &vts {
        let got: Vec<&Value> = docs.iter().filter(|d| dt(&d["vt"]) == Some(vt)).collect();
        let got = ids_of(&got.into_iter().cloned().collect::<Vec<_>>(), ids, "id");
        check(
            &format!("believed-at({vt})"),
            &got,
            &model.believed_at(None, vt),
        )?;
        digest.insert(format!("believed-at {vt}"), got.into_iter().collect());
    }

    let bvt_rows: Vec<Vec<GraphValue>> = (0..nb)
        .flat_map(|b| vts.iter().map(move |&v| (b, v)))
        .map(|(b, v)| vec![ids.beliefs[b].0.as_str().into(), dtv(v)])
        .collect();
    if !bvt_rows.is_empty() {
        let holds = store
            .read_rows(
                "given $bid: string, $vt: datetime;
                 match $b isa belief, has concept-id $bc; $bc == $bid;
                   true == holds-at($b, $vt);
                 fetch { \"id\": $bc, \"vt\": $vt };",
                &["bid".into(), "vt".into()],
                &bvt_rows,
            )
            .await?;
        let since = store
            .read_rows(
                "given $bid: string, $vt: datetime;
                 match $b isa belief, has concept-id $bc; $bc == $bid;
                   let $s = held-since($b, $vt);
                 fetch { \"id\": $bc, \"vt\": $vt, \"s\": $s };",
                &["bid".into(), "vt".into()],
                &bvt_rows,
            )
            .await?;
        for &vt in &vts {
            let got: BTreeSet<usize> = holds
                .iter()
                .filter(|d| dt(&d["vt"]) == Some(vt))
                .filter_map(|d| d["id"].as_str().and_then(|i| ids.belief_index(i)))
                .collect();
            let want: BTreeSet<usize> = (0..nb).filter(|&b| model.holds_at(b, vt)).collect();
            check(&format!("holds-at(*, {vt})"), got, want)?;
            let got: BTreeMap<usize, Option<T>> = since
                .iter()
                .filter(|d| dt(&d["vt"]) == Some(vt))
                .filter_map(|d| {
                    d["id"]
                        .as_str()
                        .and_then(|i| ids.belief_index(i))
                        .map(|b| (b, dt(&d["s"])))
                })
                .collect();
            let want: BTreeMap<usize, Option<T>> = (0..nb)
                .filter_map(|b| model.held_since(b, vt).map(|s| (b, Some(s))))
                .collect();
            check(&format!("held-since(*, {vt})"), got, want)?;
        }
    }

    let pair_rows: Vec<Vec<GraphValue>> =
        pairs.iter().map(|&(v, s)| vec![dtv(v), dtv(s)]).collect();
    let as_of = store
        .read_rows(
            "given $vt: datetime, $tt: datetime;
             match let $b in believed-as-of($vt, $tt); $b has concept-id $id;
             fetch { \"id\": $id, \"vt\": $vt, \"tt\": $tt };",
            &["vt".into(), "tt".into()],
            &pair_rows,
        )
        .await?;
    let diff = store
        .read_rows(
            "given $vt: datetime, $tt: datetime;
             match let $b, $c in knowledge-diff($vt, $tt); $b has concept-id $id;
             fetch { \"id\": $id, \"c\": $c, \"vt\": $vt, \"tt\": $tt };",
            &["vt".into(), "tt".into()],
            &pair_rows,
        )
        .await?;
    for &(vt, s) in &pairs {
        let at = |d: &&Value| key(d).0 == Some(vt) && key(d).1 == Some(s);
        let got: BTreeSet<usize> = as_of
            .iter()
            .filter(at)
            .filter_map(|d| d["id"].as_str().and_then(|i| ids.belief_index(i)))
            .collect();
        check(
            &format!("believed-as-of({vt}, {s})"),
            &got,
            &model.believed_as_of(None, vt, s),
        )?;
        digest.insert(
            format!("believed-as-of {vt} {s}"),
            got.into_iter().collect(),
        );
        let got: BTreeMap<usize, KnowledgeChange> = diff
            .iter()
            .filter(at)
            .filter_map(|d| {
                let b = d["id"].as_str().and_then(|i| ids.belief_index(i))?;
                let c = match d["c"].as_str()? {
                    "dropped" => KnowledgeChange::Dropped,
                    "added" => KnowledgeChange::Added,
                    _ => return None,
                };
                Some((b, c))
            })
            .collect();
        check(
            &format!("knowledge-diff({vt}, {s})"),
            got,
            model.knowledge_diff(None, vt, s),
        )?;
    }

    if nb > 0 {
        let bp_rows: Vec<Vec<GraphValue>> = (0..nb)
            .flat_map(|b| pairs.iter().map(move |&p| (b, p)))
            .map(|(b, (v, s))| vec![ids.beliefs[b].0.as_str().into(), dtv(v), dtv(s)])
            .collect();
        let held = store
            .read_rows(
                "given $bid: string, $vt: datetime, $tt: datetime;
                 match $b isa belief, has concept-id $bc; $bc == $bid;
                   true == held-as-of($b, $vt, $tt);
                 fetch { \"id\": $bc, \"vt\": $vt, \"tt\": $tt };",
                &["bid".into(), "vt".into(), "tt".into()],
                &bp_rows,
            )
            .await?;
        let since = store
            .read_rows(
                "given $bid: string, $vt: datetime, $tt: datetime;
                 match $b isa belief, has concept-id $bc; $bc == $bid;
                   let $s = held-since-as-of($b, $vt, $tt);
                 fetch { \"id\": $bc, \"vt\": $vt, \"tt\": $tt, \"s\": $s };",
                &["bid".into(), "vt".into(), "tt".into()],
                &bp_rows,
            )
            .await?;
        for &(vt, s) in &pairs {
            let at = |d: &&Value| key(d).0 == Some(vt) && key(d).1 == Some(s);
            let got: BTreeSet<usize> = held
                .iter()
                .filter(at)
                .filter_map(|d| d["id"].as_str().and_then(|i| ids.belief_index(i)))
                .collect();
            let want: BTreeSet<usize> = (0..nb).filter(|&b| model.held_as_of(b, vt, s)).collect();
            check(&format!("held-as-of(*, {vt}, {s})"), got, want)?;
            let got: BTreeMap<usize, Option<T>> = since
                .iter()
                .filter(at)
                .filter_map(|d| {
                    d["id"]
                        .as_str()
                        .and_then(|i| ids.belief_index(i))
                        .map(|b| (b, dt(&d["s"])))
                })
                .collect();
            let want: BTreeMap<usize, Option<T>> = (0..nb)
                .filter_map(|b| model.held_since_as_of(b, vt, s).map(|x| (b, Some(x))))
                .collect();
            check(&format!("held-since-as-of(*, {vt}, {s})"), got, want)?;
        }
    }

    // Gated functions, batched over actors.
    let actor_rows = |extra: &dyn Fn(&str) -> Vec<Vec<GraphValue>>| -> Vec<Vec<GraphValue>> {
        actors().into_iter().flat_map(extra).collect()
    };
    let sfc_rows = actor_rows(&|a| vts.iter().map(|&v| vec![a.into(), dtv(v)]).collect());
    let sfc = store
        .read_rows(
            "given $aid: string, $vt: datetime;
             match let $b, $s in select-for-context($aid, $vt); $b has concept-id $id;
             fetch { \"id\": $id, \"aid\": $aid, \"vt\": $vt };",
            &["aid".into(), "vt".into()],
            &sfc_rows,
        )
        .await?;
    let gate_rows = actor_rows(&|a| {
        (0..nb)
            .flat_map(|b| vts.iter().map(move |&v| (b, v)))
            .map(|(b, v)| vec![ids.beliefs[b].0.as_str().into(), a.into(), dtv(v)])
            .collect()
    });
    let gate = if gate_rows.is_empty() {
        Vec::new()
    } else {
        store
            .read_rows(
                "given $bid: string, $aid: string, $vt: datetime;
                 match $b isa belief, has concept-id $bc; $bc == $bid;
                   true == gate($b, $aid, $vt);
                 fetch { \"id\": $bc, \"aid\": $aid, \"vt\": $vt };",
                &["bid".into(), "aid".into(), "vt".into()],
                &gate_rows,
            )
            .await?
    };
    let items: Vec<(ItemRef, String)> = (0..nb)
        .map(|b| (ItemRef::Belief(b), ids.beliefs[b].0.clone()))
        .chain((0..model.episodes.len()).map(|e| (ItemRef::Episode(e), ids.episodes[e].0.clone())))
        .collect();
    let vis_rows = actor_rows(&|a| {
        items
            .iter()
            .map(|(_, id)| vec![id.as_str().into(), a.into()])
            .collect()
    });
    let vis = if vis_rows.is_empty() {
        Vec::new()
    } else {
        store
            .read_rows(
                "given $iid: string, $aid: string;
                 match $n isa memory-item, has concept-id $nc; $nc == $iid;
                   true == visible-to($n, $aid);
                 fetch { \"id\": $nc, \"aid\": $aid };",
                &["iid".into(), "aid".into()],
                &vis_rows,
            )
            .await?
    };

    let reader = db.writer_at(now, WritePolicy::Unrestricted).await;
    let rust_vts = spread(&vts, 3);
    let rust_ss = spread(&ss, 2);
    let limit = NonZeroUsize::new(10_000).expect("positive");
    for actor in actors() {
        let mine = |d: &&Value| d["aid"].as_str() == Some(actor);
        for &vt in &vts {
            let here = |d: &&Value| mine(d) && dt(&d["vt"]) == Some(vt);
            let got: BTreeSet<usize> = sfc
                .iter()
                .filter(here)
                .filter_map(|d| d["id"].as_str().and_then(|i| ids.belief_index(i)))
                .collect();
            check(
                &format!("select-for-context({actor}, {vt})"),
                &got,
                &model.select_for_context(actor, vt),
            )?;
            digest.insert(format!("sfc {actor} {vt}"), got.into_iter().collect());
            let got: BTreeSet<usize> = gate
                .iter()
                .filter(here)
                .filter_map(|d| d["id"].as_str().and_then(|i| ids.belief_index(i)))
                .collect();
            check(
                &format!("gate(*, {actor}, {vt})"),
                got,
                model.believed_at(Some(actor), vt),
            )?;
        }
        let got: BTreeSet<String> = vis
            .iter()
            .filter(mine)
            .filter_map(|d| d["id"].as_str().map(String::from))
            .collect();
        let want: BTreeSet<String> = items
            .iter()
            .filter(|(i, _)| model.visible(*i, actor))
            .map(|(_, id)| id.clone())
            .collect();
        check(&format!("visible-to(*, {actor})"), got, want)?;

        // The Rust read paths, on a smaller sample.
        let c = ctx(actor, now);
        let aid = ActorId::new(actor);
        let scope = ReadScope::new(&store, &aid, now);
        let list = |as_of, known_at| BeliefQuery {
            as_of,
            known_at,
            limit,
            ..BeliefQuery::default()
        };
        let page_ids = |page: reads::BeliefPage| -> BTreeSet<usize> {
            page.beliefs
                .iter()
                .filter_map(|r| ids.belief_index(&r.id))
                .collect()
        };
        for &vt in &rust_vts {
            let want = model.believed_at(Some(actor), vt);
            let got: BTreeSet<usize> = reader
                .believed_at(&c, vt)
                .await?
                .iter()
                .filter_map(|m| ids.belief_index(&m.0))
                .collect();
            check(&format!("reader believed_at({actor}, {vt})"), &got, &want)?;
            let got = page_ids(reads::belief_list(&scope, &list(Some(vt), None)).await?);
            check(&format!("belief_list({actor}, as_of {vt})"), &got, &want)?;
            for &s in &rust_ss {
                let want = model.believed_as_of(Some(actor), vt, s);
                let got: BTreeSet<usize> = reader
                    .believed_as_of(&c, vt, s)
                    .await?
                    .iter()
                    .filter_map(|m| ids.belief_index(&m.0))
                    .collect();
                check(
                    &format!("reader believed_as_of({actor}, {vt}, {s})"),
                    &got,
                    &want,
                )?;
                let got = page_ids(reads::belief_list(&scope, &list(Some(vt), Some(s))).await?);
                check(&format!("belief_list({actor}, {vt}, {s})"), &got, &want)?;
                let want = model.knowledge_diff(Some(actor), vt, s);
                let got: BTreeMap<usize, KnowledgeChange> = reader
                    .knowledge_diff(&c, vt, s)
                    .await?
                    .into_iter()
                    .filter_map(|(m, k)| ids.belief_index(&m.0).map(|b| (b, k)))
                    .collect();
                check(
                    &format!("reader knowledge_diff({actor}, {vt}, {s})"),
                    &got,
                    &want,
                )?;
                let d = reads::belief_diff(
                    &scope,
                    &DiffQuery {
                        from: s,
                        to: now,
                        as_of: Some(vt),
                    },
                )
                .await?;
                let got: BTreeMap<usize, KnowledgeChange> = d
                    .removed
                    .iter()
                    .filter_map(|r| {
                        ids.belief_index(&r.row.id)
                            .map(|b| (b, KnowledgeChange::Dropped))
                    })
                    .chain(d.added.iter().filter_map(|a| {
                        ids.belief_index(&a.row.id)
                            .map(|b| (b, KnowledgeChange::Added))
                    }))
                    .collect();
                check(
                    &format!("belief_diff({actor}, {s}→now, as_of {vt})"),
                    got,
                    want,
                )?;
            }
        }
        for &s in &rust_ss {
            let got = page_ids(reads::belief_list(&scope, &list(None, Some(s))).await?);
            check(
                &format!("belief_list({actor}, known_at {s})"),
                got,
                model.believed_as_of(Some(actor), s, s),
            )?;
        }
    }

    // The fresh actor's reads wrote no agent node.
    let agents = store
        .read(
            "given $aid: string; match $a isa agent, has agent-id $x; $x == $aid;
             fetch { \"id\": $x };",
            &["aid".into()],
            &[FRESH.into()],
        )
        .await?;
    check("agent nodes of the fresh actor", agents.len(), 0)?;
    Ok(digest)
}
