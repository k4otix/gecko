//! The facts every write records on its run: actor, kind, a playbook run's concept,
//! and the tools an MCP session called.

use std::sync::Arc;

use gecko_extension_api::{
    ActorId, ConceptId, ContextBudget, DerivationMethod, EpisodeDraft, EpistemicReader,
    EpistemicWriter, MemId, Outcome, ProvenanceSource, RecallQuery, RunContext, SupersedeMode,
    Visibility,
};

use super::support::{Fixture, StubEmbedder, StubIndex, belief_vis, ctx_at, dt};

const AT: &str = "2026-02-01T00:00:00Z";

/// One run's recorded facts.
#[derive(Debug, PartialEq)]
struct Facts {
    actor: Vec<String>,
    kind: Vec<String>,
    concept: Vec<String>,
    tools: Vec<String>,
}

fn strings(v: &serde_json::Value) -> Vec<String> {
    let mut out: Vec<String> = v
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|s| s.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out
}

async fn facts(fx: &Fixture, ctx: &RunContext) -> Facts {
    let rows = fx
        .raw_fetch(&format!(
            "match $r isa doc-run, has run-id \"{}\";
             fetch {{ \"actor\": [ $r.run-actor ], \"kind\": [ $r.run-kind ],
                      \"concept\": [ $r.run-concept ], \"tools\": [ $r.run-tool ] }};",
            ctx.run_id
        ))
        .await;
    assert_eq!(rows.len(), 1, "one doc-run for {}", ctx.run_id);
    Facts {
        actor: strings(&rows[0]["actor"]),
        kind: strings(&rows[0]["kind"]),
        concept: strings(&rows[0]["concept"]),
        tools: strings(&rows[0]["tools"]),
    }
}

fn manual(actor: &str) -> Facts {
    Facts {
        actor: vec![actor.into()],
        kind: vec!["manual".into()],
        concept: vec![],
        tools: vec![],
    }
}

fn with_source(source: ProvenanceSource) -> RunContext {
    RunContext::new(ActorId::new("agent-1"), source, dt(AT))
}

fn tool(name: &str) -> ProvenanceSource {
    ProvenanceSource::Tool { name: name.into() }
}

async fn assert_one(w: &mem_gecko::MemWriter, ctx: &RunContext, text: &str) -> MemId {
    w.assert_belief(
        ctx,
        belief_vis(text, "agent-1", 0.8, Visibility::Team),
        &[],
        DerivationMethod::HumanAssertion,
    )
    .await
    .expect("assert commits")
}

#[tokio::test]
async fn each_write_records_its_run_facts() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let run = || ctx_at("agent-1", dt(AT));

    let observe = run();
    w.observe(
        &observe,
        EpisodeDraft {
            text: "seen".into(),
            event_time: dt(AT),
            ingest_time: dt(AT),
        },
    )
    .await
    .unwrap();
    let derive = run();
    let a = assert_one(&w, &derive, "a").await;
    let b = assert_one(&w, &run(), "b").await;
    let supersede = run();
    let a2 = w
        .supersede(
            &supersede,
            a,
            belief_vis("a2", "agent-1", 0.8, Visibility::Team),
            "revised",
            SupersedeMode::WorldChange,
        )
        .await
        .unwrap()
        .id;
    let contest = run();
    w.contest(&contest, &[a2.clone(), b.clone()]).await.unwrap();
    let rests_on = run();
    w.rests_on(&rests_on, a2.clone(), std::slice::from_ref(&b))
        .await
        .unwrap();
    let predicted = assert_one(&w, &run(), "p").await;
    w.record_prediction(&run(), predicted.clone(), 0.6)
        .await
        .unwrap();
    let resolve = run();
    w.resolve_prediction(&resolve, predicted, Outcome::Confirmed)
        .await
        .unwrap();
    let retract = run();
    w.retract(&retract, b.clone(), Some("wrong")).await.unwrap();

    let index = StubIndex::with(vec![(ConceptId(a2.0.clone()), 0.9)]);
    let recaller = fx
        .writer(Some(Arc::new(StubEmbedder)), Some(index))
        .with_retrieval_provenance(true);
    let recall = run();
    recaller
        .recall(
            &recall,
            RecallQuery::now("a2"),
            ContextBudget { max_chunks: 5 },
        )
        .await
        .unwrap();

    for (name, ctx) in [
        ("observe", &observe),
        ("derive", &derive),
        ("supersede", &supersede),
        ("contest", &contest),
        ("rests_on", &rests_on),
        ("resolve_prediction", &resolve),
        ("retract", &retract),
        ("recall", &recall),
    ] {
        assert_eq!(facts(&fx, ctx).await, manual("agent-1"), "{name}");
    }
    fx.drop_db().await;
}

#[tokio::test]
async fn a_playbook_run_records_its_concept() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let ctx = with_source(ProvenanceSource::ExecutableDoc {
        concept_id: ConceptId("playbooks/x".into()),
    });
    assert_one(&w, &ctx, "from a playbook").await;
    assert_one(&w, &ctx, "again").await;
    assert_eq!(
        facts(&fx, &ctx).await,
        Facts {
            actor: vec!["agent-1".into()],
            kind: vec!["executable-doc".into()],
            concept: vec!["playbooks/x".into()],
            tools: vec![],
        }
    );
    fx.drop_db().await;
}

#[tokio::test]
async fn an_mcp_session_collects_its_tools() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let session = with_source(tool("remember"));
    let call = |name: &str| RunContext {
        source: tool(name),
        ..session.clone()
    };
    assert_one(&w, &call("remember"), "one").await;
    assert_one(&w, &call("derive"), "two").await;
    assert_one(&w, &call("derive"), "three").await;
    assert_eq!(
        facts(&fx, &session).await,
        Facts {
            actor: vec!["agent-1".into()],
            kind: vec!["tool".into()],
            concept: vec![],
            tools: vec!["derive".into(), "remember".into()],
        }
    );
    fx.drop_db().await;
}
