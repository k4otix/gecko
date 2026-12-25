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

use crate::coverage::{Coverage, Trigger};
use crate::harness::{CONCEPTS, Db, IdMap, dt};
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

pub type R<X> = Result<X, ReadError>;

pub fn actors() -> Vec<&'static str> {
    let mut a = WRITERS.to_vec();
    a.push(FRESH);
    a
}

/// `n` items of `xs`, evenly spaced, keeping the first and last.
pub fn spread<X: Copy>(xs: &[X], n: usize) -> Vec<X> {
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

fn mismatch(m: String) -> ReadError {
    ReadError::Mismatch(m)
}

/// The model index of belief id `id`; any other id is a mismatch.
pub fn bix_str(ids: &IdMap, id: &str) -> R<usize> {
    ids.belief_index(id).ok_or_else(|| {
        mismatch(format!(
            "a belief read returned {id}, not a belief the model holds"
        ))
    })
}

/// [`bix_str`] of a fetched id.
pub fn bix(ids: &IdMap, v: &Value) -> R<usize> {
    let id = v
        .as_str()
        .ok_or_else(|| mismatch(format!("a read returned a non-string id {v}")))?;
    bix_str(ids, id)
}

/// The concept-pool index of concept id `id`; any other id is a mismatch.
fn cix(v: &str) -> R<usize> {
    CONCEPTS
        .iter()
        .position(|c| *c == v)
        .ok_or_else(|| mismatch(format!("a concept read returned {v}, not a pooled concept")))
}

/// The model item live id `id` names; any other id is a mismatch.
fn item_ref(ids: &IdMap, id: &str) -> R<ItemRef> {
    ids.belief_index(id)
        .map(ItemRef::Belief)
        .or_else(|| {
            ids.episodes
                .iter()
                .position(|e| e.0 == id)
                .map(ItemRef::Episode)
        })
        .ok_or_else(|| mismatch(format!("a read returned {id}, not an item the model holds")))
}

/// A fetched datetime, or a mismatch.
fn need_dt(v: &Value) -> R<T> {
    dt(v).ok_or_else(|| mismatch(format!("a read returned a non-datetime {v}")))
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
pub async fn end_reads(
    db: &Db,
    model: &Model,
    ids: &IdMap,
    stamps: &[T],
    now: T,
    cov: &Coverage,
) -> R<ReadDigest> {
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
        let got: BTreeSet<usize> = docs
            .iter()
            .filter(|d| dt(&d["vt"]) == Some(vt))
            .map(|d| bix(ids, &d["id"]))
            .collect::<R<_>>()?;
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
                .map(|d| bix(ids, &d["id"]))
                .collect::<R<_>>()?;
            let want: BTreeSet<usize> = (0..nb).filter(|&b| model.holds_at(b, vt)).collect();
            check(&format!("holds-at(*, {vt})"), got, want)?;
            let got: BTreeMap<usize, Option<T>> = since
                .iter()
                .filter(|d| dt(&d["vt"]) == Some(vt))
                .map(|d| Ok((bix(ids, &d["id"])?, Some(need_dt(&d["s"])?))))
                .collect::<R<_>>()?;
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
            .map(|d| bix(ids, &d["id"]))
            .collect::<R<_>>()?;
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
            .map(|d| {
                let b = bix(ids, &d["id"])?;
                let c = match d["c"].as_str() {
                    Some("dropped") => KnowledgeChange::Dropped,
                    Some("added") => KnowledgeChange::Added,
                    _ => return Err(mismatch(format!("knowledge-diff change {}", d["c"]))),
                };
                Ok((b, c))
            })
            .collect::<R<_>>()?;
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
                .map(|d| bix(ids, &d["id"]))
                .collect::<R<_>>()?;
            let want: BTreeSet<usize> = (0..nb).filter(|&b| model.held_as_of(b, vt, s)).collect();
            check(&format!("held-as-of(*, {vt}, {s})"), got, want)?;
            let got: BTreeMap<usize, Option<T>> = since
                .iter()
                .filter(at)
                .map(|d| Ok((bix(ids, &d["id"])?, Some(need_dt(&d["s"])?))))
                .collect::<R<_>>()?;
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

    let reader = db.writer_at(now, WritePolicy::Unrestricted).await?;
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
                .map(|d| bix(ids, &d["id"]))
                .collect::<R<_>>()?;
            check(
                &format!("select-for-context({actor}, {vt})"),
                &got,
                &model.select_for_context(actor, vt),
            )?;
            digest.insert(format!("sfc {actor} {vt}"), got.into_iter().collect());
            let got: BTreeSet<usize> = gate
                .iter()
                .filter(here)
                .map(|d| bix(ids, &d["id"]))
                .collect::<R<_>>()?;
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
        let page_ids = |page: reads::BeliefPage| -> R<BTreeSet<usize>> {
            if page.has_more {
                return Err(mismatch(format!(
                    "belief_list({actor}) has more than one page"
                )));
            }
            page.beliefs
                .iter()
                .map(|r| bix_str(ids, &r.id))
                .collect::<R<_>>()
        };
        for &vt in &rust_vts {
            let want = model.believed_at(Some(actor), vt);
            let got: BTreeSet<usize> = reader
                .believed_at(&c, vt)
                .await?
                .iter()
                .map(|m| bix_str(ids, &m.0))
                .collect::<R<_>>()?;
            check(&format!("reader believed_at({actor}, {vt})"), &got, &want)?;
            if actor == FRESH && !got.is_empty() {
                cov.hit(Trigger::FreshSawTeamOrShared);
            }
            let got = page_ids(reads::belief_list(&scope, &list(Some(vt), None)).await?)?;
            check(&format!("belief_list({actor}, as_of {vt})"), &got, &want)?;
            for &s in &rust_ss {
                let want = model.believed_as_of(Some(actor), vt, s);
                let got: BTreeSet<usize> = reader
                    .believed_as_of(&c, vt, s)
                    .await?
                    .iter()
                    .map(|m| bix_str(ids, &m.0))
                    .collect::<R<_>>()?;
                check(
                    &format!("reader believed_as_of({actor}, {vt}, {s})"),
                    &got,
                    &want,
                )?;
                let got = page_ids(reads::belief_list(&scope, &list(Some(vt), Some(s))).await?)?;
                check(&format!("belief_list({actor}, {vt}, {s})"), &got, &want)?;
                if model.knowledge_diff(None, vt, s).keys().any(|&b| {
                    model.beliefs[b].visibility == gecko_extension_api::Visibility::Private
                        && model.beliefs[b].owner != actor
                }) {
                    cov.hit(Trigger::PrivateDiffForNonOwner);
                }
                let want = model.knowledge_diff(Some(actor), vt, s);
                let got: BTreeMap<usize, KnowledgeChange> = reader
                    .knowledge_diff(&c, vt, s)
                    .await?
                    .into_iter()
                    .map(|(m, k)| Ok((bix_str(ids, &m.0)?, k)))
                    .collect::<R<_>>()?;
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
                let what = format!("belief_diff({actor}, {s}→now, as_of {vt})");
                let removed: Vec<usize> = d
                    .removed
                    .iter()
                    .map(|r| bix_str(ids, &r.row.id))
                    .collect::<R<_>>()?;
                let added: Vec<usize> = d
                    .added
                    .iter()
                    .map(|a| bix_str(ids, &a.row.id))
                    .collect::<R<_>>()?;
                let side = |c: KnowledgeChange| -> Vec<usize> {
                    want.iter()
                        .filter(|(_, k)| **k == c)
                        .map(|(b, _)| *b)
                        .collect()
                };
                let mut sorted_removed = removed.clone();
                sorted_removed.sort();
                let mut sorted_added = added.clone();
                sorted_added.sort();
                check(
                    &format!("{what} removed"),
                    sorted_removed,
                    side(KnowledgeChange::Dropped),
                )?;
                check(
                    &format!("{what} added"),
                    sorted_added,
                    side(KnowledgeChange::Added),
                )?;
                check(
                    &format!("{what} totals and truncation"),
                    (d.removed_total, d.added_total, d.truncated),
                    (removed.len() as u64, added.len() as u64, false),
                )?;
            }
        }
        for &s in &rust_ss {
            let got = page_ids(reads::belief_list(&scope, &list(None, Some(s))).await?)?;
            check(
                &format!("belief_list({actor}, known_at {s})"),
                got,
                model.believed_as_of(Some(actor), s, s),
            )?;
        }
    }

    lineage_reads(db, model, ids, &pairs, now, &mut digest).await?;

    Ok(digest)
}

/// Lineage, edge and identity reads: timeline, `is-superseded`, cards, contradictions,
/// anomalies, blast radius, derivation chains and canonical entities.
async fn lineage_reads(
    db: &Db,
    model: &Model,
    ids: &IdMap,
    pairs: &[(T, T)],
    now: T,
    digest: &mut ReadDigest,
) -> R<()> {
    let store = db.store();
    let reader = db.writer_at(now, WritePolicy::Unrestricted).await?;
    let nb = model.beliefs.len();
    let limit = NonZeroUsize::new(10_000).expect("positive");
    let stamps: BTreeSet<T> = pairs.iter().map(|&(_, s)| s).collect();

    for b in 0..nb {
        let id = &ids.beliefs[b];
        check(
            &format!("is_superseded({})", id.0),
            reader.is_superseded(id).await?,
            model.is_superseded(b),
        )?;
        let got: BTreeSet<ItemRef> = reader
            .derivation_chain(id.clone())
            .await?
            .iter()
            .map(|m| item_ref(ids, &m.0))
            .collect::<R<_>>()?;
        check(
            &format!("derivation_chain({})", id.0),
            got,
            model.derivation_chain(b),
        )?;
    }
    let items: Vec<ItemRef> = (0..nb)
        .map(ItemRef::Belief)
        .chain((0..model.episodes.len()).map(ItemRef::Episode))
        .collect();
    for &item in &items {
        let id = match item {
            ItemRef::Belief(b) => ids.beliefs[b].clone(),
            ItemRef::Episode(e) => ids.episodes[e].clone(),
        };
        let got: BTreeSet<ItemRef> = reader
            .blast_radius(id.clone())
            .await?
            .iter()
            .map(|m| item_ref(ids, &m.0))
            .collect::<R<_>>()?;
        check(
            &format!("blast_radius({})", id.0),
            got,
            model.blast_radius(item),
        )?;
    }

    // Contradictions and contested-as-of, batched.
    if nb > 1 {
        let pair_rows: Vec<Vec<GraphValue>> = (0..nb)
            .flat_map(|a| (0..nb).map(move |b| (a, b)))
            .map(|(a, b)| {
                vec![
                    ids.beliefs[a].0.as_str().into(),
                    ids.beliefs[b].0.as_str().into(),
                ]
            })
            .collect();
        let docs = store
            .read_rows(
                "given $x: string, $y: string;
                 match $a isa belief, has concept-id $ac; $ac == $x;
                   $b isa belief, has concept-id $bc; $bc == $y;
                   true == contradicts($a, $b);
                 fetch { \"a\": $ac, \"b\": $bc };",
                &["x".into(), "y".into()],
                &pair_rows,
            )
            .await?;
        let got: BTreeSet<(usize, usize)> = docs
            .iter()
            .map(|d| Ok((bix(ids, &d["a"])?, bix(ids, &d["b"])?)))
            .collect::<R<_>>()?;
        let want: BTreeSet<(usize, usize)> = (0..nb)
            .flat_map(|a| (0..nb).map(move |b| (a, b)))
            .filter(|&(a, b)| model.contradicts(a, b))
            .collect();
        check("contradicts", got, want)?;
    }
    if nb > 0 {
        let rows: Vec<Vec<GraphValue>> = (0..nb)
            .flat_map(|b| stamps.iter().map(move |&s| (b, s)))
            .map(|(b, s)| vec![ids.beliefs[b].0.as_str().into(), dtv(s)])
            .collect();
        let docs = store
            .read_rows(
                "given $bid: string, $tt: datetime;
                 match $b isa belief, has concept-id $bc; $bc == $bid;
                   true == contested-as-of($b, $tt);
                 fetch { \"id\": $bc, \"tt\": $tt };",
                &["bid".into(), "tt".into()],
                &rows,
            )
            .await?;
        let got: BTreeSet<(usize, T)> = docs
            .iter()
            .map(|d| Ok((bix(ids, &d["id"])?, need_dt(&d["tt"])?)))
            .collect::<R<_>>()?;
        let want: BTreeSet<(usize, T)> = (0..nb)
            .flat_map(|b| stamps.iter().map(move |&s| (b, s)))
            .filter(|&(b, s)| model.contested_as_of(b, s))
            .collect();
        check("contested-as-of", got, want)?;
    }

    // Canonical entities, at now and as recorded at each probe.
    let concept_rows: Vec<Vec<GraphValue>> = (0..CONCEPTS.len())
        .flat_map(|k| pairs.iter().map(move |&p| (k, p)))
        .map(|(k, (v, s))| vec![CONCEPTS[k].into(), dtv(v), dtv(s)])
        .collect();
    let docs = store
        .read_rows(
            "given $kid: string, $vt: datetime, $tt: datetime;
             match $k isa concept, has concept-id $kc; $kc == $kid;
               let $m in canonical-entity-as-of($k, $vt, $tt); $m has concept-id $mc;
             fetch { \"k\": $kc, \"m\": $mc, \"vt\": $vt, \"tt\": $tt };",
            &["kid".into(), "vt".into(), "tt".into()],
            &concept_rows,
        )
        .await?;
    for (k, &kid) in CONCEPTS.iter().enumerate() {
        for &(vt, s) in pairs {
            let got: BTreeSet<usize> = docs
                .iter()
                .filter(|d| {
                    d["k"].as_str() == Some(kid)
                        && dt(&d["vt"]) == Some(vt)
                        && dt(&d["tt"]) == Some(s)
                })
                .map(|d| cix(d["m"].as_str().unwrap_or_default()))
                .collect::<R<_>>()?;
            check(
                &format!("canonical-entity-as-of({kid}, {vt}, {s})"),
                got,
                model.canonical(k, vt, Some(s)),
            )?;
        }
        let want = model.canonical(k, now, None);
        let rec = gecko_extension_api::ConceptId(kid.to_string());
        let got: BTreeSet<usize> = reader
            .canonical_entity(&rec)
            .await?
            .iter()
            .map(|c| cix(&c.0))
            .collect::<R<_>>()?;
        check(&format!("canonical_entity({kid})"), &got, &want)?;
        digest.insert(format!("canonical {kid}"), got.into_iter().collect());
        let got: BTreeSet<usize> = reader
            .canonical_entity_as_of(&rec, now, now)
            .await?
            .iter()
            .map(|c| cix(&c.0))
            .collect::<R<_>>()?;
        check(
            &format!("canonical_entity_as_of({kid}, now, now)"),
            &got,
            &want,
        )?;
        let at = store
            .read(
                "given $kid: string, $t: datetime;
                 match $k isa concept, has concept-id $kc; $kc == $kid;
                   let $m in canonical-entity-at($k, $t); $m has concept-id $mc;
                 fetch { \"m\": $mc };",
                &["kid".into(), "t".into()],
                &[kid.into(), dtv(now)],
            )
            .await?;
        let got: BTreeSet<usize> = at
            .iter()
            .map(|d| cix(d["m"].as_str().unwrap_or_default()))
            .collect::<R<_>>()?;
        check(&format!("canonical-entity-at({kid}, now)"), got, want)?;
    }

    // Per-actor read models.
    for actor in actors() {
        let aid = ActorId::new(actor);
        let scope = ReadScope::new(&store, &aid, now);
        let vis = |b: usize| model.visible(ItemRef::Belief(b), actor);

        let page = reads::timeline(&scope, &reads::TimelineQuery { limit, after: None }).await?;
        check(&format!("timeline({actor}) has_more"), page.has_more, false)?;
        let mut got: BTreeSet<(usize, Option<usize>, Option<Mode>)> = BTreeSet::new();
        let mut insert = |e: (usize, Option<usize>, Option<Mode>)| -> R<()> {
            if got.insert(e) {
                Ok(())
            } else {
                Err(mismatch(format!("timeline({actor}) lists {e:?} twice")))
            }
        };
        for e in page.events {
            match e {
                reads::TimelineEvent::Supersede {
                    superseded,
                    superseding,
                    effect,
                    ..
                } => {
                    let mode = match effect {
                        reads::SupersedeEffect::WorldChange { effective_at } => {
                            Mode::WorldChange { eff: effective_at }
                        }
                        reads::SupersedeEffect::Correction => Mode::Correction,
                    };
                    insert((
                        bix_str(ids, &superseded)?,
                        Some(bix_str(ids, &superseding)?),
                        Some(mode),
                    ))?;
                }
                reads::TimelineEvent::Retract { belief, .. } => {
                    insert((bix_str(ids, &belief)?, None, None))?;
                }
            }
        }
        let want: BTreeSet<(usize, Option<usize>, Option<Mode>)> = (0..nb)
            .filter_map(|b| match model.beliefs[b].lineage {
                Lineage::Superseded { by, mode } if vis(b) && vis(by) => {
                    Some((b, Some(by), Some(mode)))
                }
                Lineage::Retracted if vis(b) => Some((b, None, None)),
                _ => None,
            })
            .collect();
        check(&format!("timeline({actor})"), &got, &want)?;

        for b in 0..nb {
            let id = &ids.beliefs[b].0;
            let card = reads::belief_card(&scope, id).await?;
            let got = match card {
                None => None,
                Some(c) => Some((
                    c.row.state.as_str().to_string(),
                    c.superseded_by.map(|l| bix_str(ids, &l.id)).transpose()?,
                    c.rests_on
                        .iter()
                        .map(|a| item_ref(ids, a))
                        .collect::<R<Vec<_>>>()?,
                )),
            };
            let want = vis(b).then(|| {
                let next = match model.beliefs[b].lineage {
                    Lineage::Superseded { by, .. } if vis(by) => Some(by),
                    _ => None,
                };
                let mut rests_on: Vec<ItemRef> =
                    model.visible_assumptions(b, actor).into_iter().collect();
                rests_on.sort_by_key(|a| ids.item(Some(*a)).0);
                let state = state_of(model.beliefs[b].lineage).to_string();
                (state, next, rests_on)
            });
            check(&format!("belief_card({actor}, {id})"), got, want)?;

            let preview = reads::blast_radius_preview(&scope, id).await?;
            let got = match preview {
                None => None,
                Some(p) => Some(
                    p.dependents
                        .iter()
                        .map(|d| bix_str(ids, &d.id))
                        .collect::<R<BTreeSet<usize>>>()?,
                ),
            };
            let want = vis(b).then(|| {
                model
                    .blast_radius(ItemRef::Belief(b))
                    .into_iter()
                    .filter_map(|i| match i {
                        ItemRef::Belief(d) if d != b => Some(d),
                        _ => None,
                    })
                    .filter(|&d| vis(d) && model.holds_at(d, now))
                    .collect()
            });
            check(&format!("blast_radius_preview({actor}, {id})"), got, want)?;
        }

        let page = reads::anomaly_list(
            &scope,
            &reads::AnomalyQuery {
                status: None,
                known_at: None,
                limit,
                cursor: None,
            },
        )
        .await?;
        check(
            &format!("anomaly_list({actor}) has_more"),
            page.has_more,
            false,
        )?;
        let got: BTreeSet<usize> = page
            .anomalies
            .iter()
            .map(|a| {
                ids.anomalies
                    .iter()
                    .position(|x| *x == a.id)
                    .ok_or_else(|| mismatch(format!("anomaly_list returned unknown {}", a.id)))
            })
            .collect::<R<_>>()?;
        check(
            &format!("anomaly_list({actor})"),
            &got,
            &model.anomalies_visible_to(actor),
        )?;
        digest.insert(format!("anomalies {actor}"), got.into_iter().collect());
    }
    Ok(())
}

fn state_of(l: Lineage) -> &'static str {
    match l {
        Lineage::Asserted => "asserted",
        Lineage::Superseded { .. } => "superseded",
        Lineage::Retracted => "retracted",
    }
}
