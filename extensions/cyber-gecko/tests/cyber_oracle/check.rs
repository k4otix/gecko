//! Running one case and comparing every cyber read with the reference evaluator.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use cyber_gecko::detect::{self, DetectError};
use gecko_extension_api::{ActorId, EpistemicError, GraphReader, GraphValue};
use proptest::test_runner::TestCaseError;
use serde_json::Value;

use crate::coverage::Coverage;
use crate::graph::*;
use crate::harness::{CaseError, Db};
use crate::model::{Eval, Row};
use crate::now;
use crate::plan_check::check_plan;

impl From<DetectError> for CaseError {
    fn from(e: DetectError) -> Self {
        match e {
            DetectError::Epistemic(e) => CaseError::Db(e),
            other => CaseError::Fail(format!("detect error: {other}")),
        }
    }
}

/// Each read's debug form, keyed by read and actor.
pub type Digest = BTreeMap<String, String>;

/// Concept ids to graph indices, by kind.
pub struct IdMap(BTreeMap<String, (&'static str, usize)>);

impl IdMap {
    pub fn new(g: &GenGraph) -> IdMap {
        let mut m = BTreeMap::new();
        for t in 0..g.techniques.len() {
            m.insert(technique_concept_id(g, t), ("technique", t));
        }
        for l in 0..g.logics {
            m.insert(concept_id("logic", l), ("logic", l));
        }
        IdMap(m)
    }

    /// The index of `id`, which must be a `kind` the graph holds.
    pub fn parse(&self, kind: &str, id: &str) -> Result<usize, String> {
        match self.0.get(id) {
            Some((k, i)) if *k == kind => Ok(*i),
            Some((k, _)) => Err(format!("'{id}' is a {k}, not a {kind}")),
            None => Err(format!("'{id}' is no {kind} of the graph")),
        }
    }
}

fn field<'a>(row: &'a Value, name: &str) -> Result<&'a str, String> {
    row[name]
        .as_str()
        .ok_or_else(|| format!("a row has no string `{name}`: {row}"))
}

/// The rows of `claim-platforms(NOW)`, each id parsed strictly; repeated rows are
/// one per matching belief and collapse.
pub fn claim_platform_rows(ids: &IdMap, rows: &[Value]) -> Result<BTreeSet<Row>, String> {
    rows.iter()
        .map(|r| {
            let d = field(r, "d")?;
            let t = field(r, "t")?;
            ids.parse("logic", d)?;
            ids.parse("technique", t)?;
            let p = field(r, "p")?;
            if !PLATFORMS.contains(&p) {
                return Err(format!("unknown platform in {r}"));
            }
            let raw = field(r, "s")?;
            let s = ["covered", "blind", "unassessed"]
                .into_iter()
                .find(|s| *s == raw)
                .ok_or_else(|| format!("unknown status in {r}"))?;
            Ok((d.to_string(), t.to_string(), p.to_string(), s))
        })
        .collect()
}

/// The technique ids of `undetected-techniques(NOW)`, each once.
pub fn undetected_ids(ids: &IdMap, rows: &[Value]) -> Result<BTreeSet<String>, String> {
    let mut out = BTreeSet::new();
    for r in rows {
        let id = field(r, "id")?;
        ids.parse("technique", id)?;
        if !out.insert(id.to_string()) {
            return Err(format!("'{id}' returned twice"));
        }
    }
    Ok(out)
}

/// A case's outcome: an unreachable server records the fault and passes, so the run
/// stops without shrinking against a dead server.
pub fn settle(
    r: Result<Digest, CaseError>,
    fault: &OnceLock<String>,
) -> Result<Digest, TestCaseError> {
    match r {
        Ok(d) => Ok(d),
        Err(CaseError::Db(EpistemicError::Unreachable(m))) => {
            let _ = fault.set(m);
            Ok(Digest::new())
        }
        Err(CaseError::Db(e)) => Err(TestCaseError::fail(format!("TypeDB error: {e}"))),
        Err(CaseError::Fail(m)) => Err(TestCaseError::fail(m)),
    }
}

/// Runs `g` on a freshly reset database and checks every read.
pub async fn run_case(
    db: &Db,
    g: &GenGraph,
    fault: &OnceLock<String>,
    cov: &Coverage,
) -> Result<(), TestCaseError> {
    run_case_digest(db, g, fault, cov).await.map(|_| ())
}

/// [`run_case`], returning each read's digest. Once `fault` holds an unreachable
/// server's error, every case returns an empty digest at once.
pub async fn run_case_digest(
    db: &Db,
    g: &GenGraph,
    fault: &OnceLock<String>,
    cov: &Coverage,
) -> Result<Digest, TestCaseError> {
    if fault.get().is_some() {
        return Ok(Digest::new());
    }
    let outcome = case(db, g).await;
    if outcome.is_ok() {
        crate::coverage::count(g, cov);
    }
    settle(outcome, fault)
}

pub fn mismatch<T: std::fmt::Debug>(what: &str, got: &T, want: &T, g: &GenGraph) -> CaseError {
    CaseError::Fail(format!(
        "{what}:\n  live:      {got:?}\n  evaluator: {want:?}\n  graph: {g:?}"
    ))
}

async fn case(db: &Db, g: &GenGraph) -> Result<Digest, CaseError> {
    let violations = schema_violations(g);
    if !violations.is_empty() {
        return Err(CaseError::Fail(format!(
            "the generated graph breaks the schema: {violations:?}"
        )));
    }
    db.reset().await?;
    db.init().await?;
    db.insert_structure(g).await?;
    let claims = db.write_claims(g).await?;
    let verdicts = db.write_verdicts(g, &claims).await?;
    db.retire_after_claims(g).await?;

    let e = Eval::new(g);
    let ids = IdMap::new(g);
    let store = db.store();
    let mut digest = Digest::new();
    let at = || vec![GraphValue::Datetime(now())];

    let rows = store
        .read(
            "given $now: datetime; match let $d, $t, $p, $s in claim-platforms($now); \
             fetch { \"d\": $d.concept-id, \"t\": $t.concept-id, \"p\": $p, \"s\": $s };",
            &["now".into()],
            &at(),
        )
        .await?;
    let got = claim_platform_rows(&ids, &rows).map_err(CaseError::Fail)?;
    let want = e.claim_platform_rows();
    if got != want {
        return Err(mismatch("claim-platforms(NOW)", &got, &want, g));
    }
    digest.insert("claim-platforms".into(), format!("{got:?}"));

    let rows = store
        .read(
            "given $now: datetime; match let $t in undetected-techniques($now); \
             fetch { \"id\": $t.concept-id };",
            &["now".into()],
            &at(),
        )
        .await?;
    let got = undetected_ids(&ids, &rows).map_err(CaseError::Fail)?;
    let want = e.undetected();
    if got != want {
        return Err(mismatch("undetected-techniques(NOW)", &got, &want, g));
    }
    digest.insert("undetected-techniques".into(), format!("{got:?}"));

    for actor in WRITERS.iter().copied().chain([FRESH]) {
        let who = ActorId::new(actor);
        let got: BTreeSet<Row> = detect::claim_platform_statuses(&store, &who, now()).await?;
        let want = e.statuses(actor);
        if got != want {
            return Err(mismatch(
                &format!("claim_platform_statuses({actor})"),
                &got,
                &want,
                g,
            ));
        }
        digest.insert(format!("statuses {actor}"), format!("{got:?}"));

        let got = detect::coverage_gaps(&store, &who, now()).await?;
        let want = e.coverage_gaps(actor);
        if got != want {
            return Err(mismatch(&format!("coverage_gaps({actor})"), &got, &want, g));
        }
        digest.insert(format!("coverage_gaps {actor}"), format!("{got:?}"));

        let got = judged(detect::blinded(&store, &who, now()).await)?;
        let want = e.blinded(actor).map_err(str::to_string);
        if got != want {
            return Err(mismatch(&format!("blinded({actor})"), &got, &want, g));
        }
        digest.insert(format!("blinded {actor}"), format!("{got:?}"));

        let got = judged(detect::recommend_sources(&store, &who, now()).await)?;
        match (&got, e.recommend_facts(actor)) {
            (Ok(plan), Ok(facts)) => check_plan(&facts, plan).map_err(|m| {
                CaseError::Fail(format!("recommend_sources({actor}): {m}\n  graph: {g:?}"))
            })?,
            (Err(a), Err(b)) if a == b => {}
            (got, want) => {
                return Err(CaseError::Fail(format!(
                    "recommend_sources({actor}): live {got:?}, evaluator {want:?}\n  graph: {g:?}"
                )));
            }
        }
        digest.insert(format!("recommend {actor}"), format!("{got:?}"));
    }

    crate::workbench::check(&store, g, &claims, &verdicts, &mut digest).await?;

    let agents = store
        .read(
            "given $id: string; match $a isa agent, has agent-id $aid; $aid == $id; \
             fetch { \"id\": $aid };",
            &["id".into()],
            &[GraphValue::from(FRESH)],
        )
        .await?;
    if !agents.is_empty() {
        return Err(CaseError::Fail(format!(
            "a read wrote an agent node for {FRESH}"
        )));
    }
    Ok(digest)
}

/// A read's result with a `NotJudgeable` refusal as its resource; any other error
/// stops the case.
fn judged<T>(r: Result<T, DetectError>) -> Result<Result<T, String>, CaseError> {
    match r {
        Ok(v) => Ok(Ok(v)),
        Err(DetectError::NotJudgeable { resource, .. }) => Ok(Err(resource)),
        Err(e) => Err(e.into()),
    }
}
