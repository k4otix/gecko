use std::sync::Mutex;

use gecko_extension_api::ledger::{
    ActorClass, AssertRequest, Audience, CallOutcome, Candidate, Contested, Draft, EndRequest,
    Ended, IngestRequest, Message, Method, NearDuplicate, NearDuplicates, ObservationDraft,
    RecallRequest, Related, Retraction, Tier, Undermined, WithdrawnKind,
};
use gecko_extension_api::{
    ActorId, Chunk, ConceptId, DateTime, EdgeId, MemId, ProvenanceSource, RunId,
};

use super::request::DEFAULT_RECALL_MAX_CHUNKS;
use super::*;

/// What reached the ledger.
#[derive(Debug, Clone, PartialEq)]
enum Asked {
    Observe(String, Option<DateTime>),
    Ingest(IngestRequest),
    Assert(AssertRequest),
    End(EndRequest),
    Withdraw(String, Option<String>),
    Contest(Vec<MemId>),
    RestsOn(MemId, Vec<MemId>),
    Recall(RecallRequest),
}

type Answer<T> = Result<T, EpistemicError>;

/// A ledger that notes what it is asked, by which run, and gives set answers.
struct FakeLedger {
    asked: Mutex<Vec<(RunContext, Asked)>>,
    /// The answer to the first `ingest`.
    ingested: Mutex<Option<Ingested>>,
    asserted: Asserted,
    ended: Ended,
    withdrawn: Withdrawn,
    /// Refuses every `observe` for a reason of authority.
    denies: bool,
}

impl Default for FakeLedger {
    fn default() -> Self {
        Self {
            asked: Mutex::default(),
            ingested: Mutex::new(Some(Ingested {
                results: Vec::new(),
                uncited_messages: 0,
            })),
            asserted: Asserted::Written("mem/bel/new".into()),
            ended: ended(),
            withdrawn: Withdrawn {
                edge: "mem/edge/1".into(),
                kind: WithdrawnKind::RestsOn,
                restored: None,
                ended_successor: None,
                undermined: Ok(UnderminedBeliefs::default()),
            },
            denies: false,
        }
    }
}

fn ended() -> Ended {
    Ended {
        id: "mem/bel/old".into(),
        edge: "mem/edge/1".into(),
        successor: Some("mem/bel/new".into()),
        effective_at: Some(at(5)),
        undermined: Ok(UnderminedBeliefs {
            beliefs: vec![("mem/bel/x".into(), Undermined::Expired)],
            more: true,
        }),
    }
}

impl FakeLedger {
    fn note(&self, ctx: &RunContext, asked: Asked) {
        self.asked.lock().unwrap().push((ctx.clone(), asked));
    }

    fn asked(&self) -> Vec<Asked> {
        let asked = self.asked.lock().unwrap();
        asked.iter().map(|(_, asked)| asked.clone()).collect()
    }
}

#[async_trait::async_trait]
impl LedgerWriter for FakeLedger {
    async fn observe(
        &self,
        ctx: &RunContext,
        text: &str,
        event_time: Option<DateTime>,
    ) -> Answer<MemId> {
        self.note(ctx, Asked::Observe(text.into(), event_time));
        if self.denies {
            return Err(EpistemicError::EntrenchmentViolation("not yours".into()));
        }
        Ok("mem/ep/1".into())
    }

    async fn ingest(&self, ctx: &RunContext, req: IngestRequest) -> Answer<Ingested> {
        self.note(ctx, Asked::Ingest(req));
        Ok(self.ingested.lock().unwrap().take().expect("one ingest"))
    }

    async fn assert(&self, _: &RunContext, _: Draft) -> Answer<MemId> {
        unreachable!("a caller's assertion goes through assert_request")
    }

    async fn assert_request(&self, ctx: &RunContext, req: AssertRequest) -> Answer<Asserted> {
        self.note(ctx, Asked::Assert(req));
        Ok(self.asserted.clone())
    }

    async fn end(&self, ctx: &RunContext, req: EndRequest) -> Answer<Ended> {
        self.note(ctx, Asked::End(req));
        Ok(self.ended.clone())
    }

    async fn withdraw(
        &self,
        ctx: &RunContext,
        id: &str,
        reason: Option<&str>,
    ) -> Answer<Withdrawn> {
        self.note(ctx, Asked::Withdraw(id.into(), reason.map(Into::into)));
        Ok(self.withdrawn.clone())
    }

    async fn contest(&self, ctx: &RunContext, claims: &[MemId]) -> Answer<Contested> {
        self.note(ctx, Asked::Contest(claims.to_vec()));
        Ok(Contested {
            anomaly: "mem/anom/1".into(),
            edge: "mem/edge/1".into(),
        })
    }

    async fn rests_on(
        &self,
        ctx: &RunContext,
        resting: &MemId,
        assumptions: &[MemId],
    ) -> Answer<Vec<(MemId, EdgeId)>> {
        self.note(ctx, Asked::RestsOn(resting.clone(), assumptions.to_vec()));
        Ok(assumptions
            .iter()
            .map(|id| (id.clone(), EdgeId(format!("edge of {id}"))))
            .collect())
    }
}

#[async_trait::async_trait]
impl LedgerReader for FakeLedger {
    async fn believed_at(&self, _: &RunContext, _: DateTime) -> Answer<Vec<MemId>> {
        unreachable!("not a guest's read")
    }

    async fn believed_as_of(&self, _: &RunContext, _: DateTime, _: DateTime) -> Answer<Vec<MemId>> {
        unreachable!("not a guest's read")
    }

    async fn blast_radius(&self, _: &RunContext, _: &MemId) -> Answer<Vec<MemId>> {
        unreachable!("not a guest's read")
    }

    async fn recall(&self, ctx: &RunContext, req: RecallRequest) -> Answer<Vec<Chunk>> {
        self.note(ctx, Asked::Recall(req));
        Ok(vec![Chunk {
            id: "mem/bel/1".into(),
            text: "seen".into(),
            score: 0.5,
            matched_identifiers: vec!["q1".into()],
        }])
    }

    async fn recall_unrecorded(&self, _: &RunContext, _: RecallRequest) -> Answer<Vec<Chunk>> {
        unreachable!("not a guest's read")
    }
}

fn at(day: u32) -> DateTime {
    format!("2026-03-{day:02}T00:00:00Z").parse().unwrap()
}

fn run(class: ActorClass) -> RunContext {
    let source = ProvenanceSource::ExecutableDoc {
        concept_id: ConceptId::new("playbooks/p"),
    };
    RunContext::new(ActorId::new("ada"), source, at(1)).with_class(class)
}

/// Sends `payload` to `ledger` in a run of `class`.
async fn send(
    ledger: &FakeLedger,
    class: ActorClass,
    func: MemHostFn,
    payload: &Value,
) -> Result<Value, MemCallError> {
    dispatch(ledger, ledger, &run(class), func, payload).await
}

fn ids(ids: &[&str]) -> Vec<MemId> {
    ids.iter().copied().map(MemId::new).collect()
}

/// catches: a field that is lost, or read into another one, on its way to the ledger.
#[tokio::test]
async fn every_field_of_a_payload_reaches_the_ledger() {
    let day = |day: u32| json!(at(day).to_rfc3339());
    let draft = json!({
        "text": "t", "evidence": ["a", "b"], "method": "external-tool", "confidence": 0.5,
        "valid_from": "2026-03-02T02:00:00+02:00", "valid_to": day(3), "visibility": "team",
    });
    let read = Draft {
        text: "t".into(),
        method: Some(Method::ExternalTool),
        confidence: Some(0.5),
        evidence: ids(&["a", "b"]),
        valid_from: Some(at(2)),
        valid_to: Some(at(3)),
        visibility: Some(Audience::Team),
    };
    let with = |key: &str, value: Value| {
        let mut payload = draft.clone();
        payload[key] = value;
        payload
    };
    let plain = |text: &str| Draft {
        text: text.into(),
        method: Some(Method::HumanAssertion),
        ..Draft::default()
    };
    let end = |id: &str| EndRequest {
        id: id.into(),
        successor: None,
        effective_at: None,
        same_claim: false,
        reason: None,
        max_tier: None,
    };
    let recall = |text: &str| RecallRequest {
        text: text.into(),
        max_chunks: DEFAULT_RECALL_MAX_CHUNKS,
        ..RecallRequest::default()
    };
    let cases = [
        (
            MemHostFn::Observe,
            json!({ "text": "t", "event_time": day(2) }),
            Asked::Observe("t".into(), Some(at(2))),
        ),
        (
            MemHostFn::Observe,
            json!({ "text": "t", "event_time": null }),
            Asked::Observe("t".into(), None),
        ),
        (
            MemHostFn::Ingest,
            json!({
                "messages": [
                    { "text": "m", "author": "ben", "at": "2026-03-02T02:00:00+02:00" },
                    { "text": "n", "author": null },
                ],
                "candidates": [
                    { "text": "c", "from": [1, 0.0], "confidence": 0.5 },
                    { "text": "d", "from": [0] },
                ],
                "visibility": "team",
            }),
            Asked::Ingest(
                IngestRequest::new(
                    vec![
                        Message {
                            text: "m".into(),
                            author: Some("ben".into()),
                            at: Some(at(2)),
                        },
                        Message {
                            text: "n".into(),
                            ..Message::default()
                        },
                    ],
                    vec![
                        Candidate {
                            text: "c".into(),
                            from: vec![1, 0],
                            confidence: Some(0.5),
                        },
                        Candidate {
                            text: "d".into(),
                            from: vec![0],
                            confidence: None,
                        },
                    ],
                    Some(Audience::Team),
                )
                .unwrap(),
            ),
        ),
        (
            MemHostFn::Assert,
            with("proceed", json!(true)),
            Asked::Assert(AssertRequest {
                draft: read.clone(),
                proceed: true,
                replaces: None,
            }),
        ),
        (
            MemHostFn::Assert,
            with("replaces", json!("mem/bel/old")),
            Asked::Assert(AssertRequest {
                draft: read.clone(),
                proceed: false,
                replaces: Some("mem/bel/old".into()),
            }),
        ),
        (
            MemHostFn::Assert,
            json!({ "text": "t", "method": "human-assertion" }),
            Asked::Assert(AssertRequest {
                draft: plain("t"),
                ..AssertRequest::default()
            }),
        ),
        (
            MemHostFn::End,
            json!({ "id": "b", "successor": draft, "effective_at": day(2), "reason": "r" }),
            Asked::End(EndRequest {
                successor: Some(read),
                effective_at: Some(at(2)),
                reason: Some("r".into()),
                ..end("b")
            }),
        ),
        (
            MemHostFn::End,
            json!({
                "id": "b", "same_claim": true,
                "successor": { "text": "t", "method": "human-assertion" },
            }),
            Asked::End(EndRequest {
                successor: Some(plain("t")),
                same_claim: true,
                ..end("b")
            }),
        ),
        (
            MemHostFn::End,
            json!({ "id": "b", "successor": null }),
            Asked::End(end("b")),
        ),
        (
            MemHostFn::Withdraw,
            json!({ "id": "e", "reason": "r" }),
            Asked::Withdraw("e".into(), Some("r".into())),
        ),
        (
            MemHostFn::Contest,
            json!({ "claims": ["a", "b"] }),
            Asked::Contest(ids(&["a", "b"])),
        ),
        (
            MemHostFn::RestsOn,
            json!({ "resting": "r", "assumptions": ["a", "b"] }),
            Asked::RestsOn("r".into(), ids(&["a", "b"])),
        ),
        (
            MemHostFn::Recall,
            json!({
                "text": "q", "as_of": day(2), "known_at": day(3), "max_chunks": 3.0,
                "min_tier": "tool-derived", "edge_kind": "claims", "exclude_contested": true,
            }),
            Asked::Recall(RecallRequest {
                text: "q".into(),
                as_of: Some(at(2)),
                known_at: Some(at(3)),
                max_chunks: 3,
                min_tier: Some(Tier::ToolDerived),
                edge_kind: Some("claims".into()),
                exclude_contested: true,
            }),
        ),
        (
            MemHostFn::Recall,
            json!({ "text": "q" }),
            Asked::Recall(recall("q")),
        ),
        (
            MemHostFn::Recall,
            json!({ "as_of": day(2) }),
            Asked::Recall(RecallRequest {
                as_of: Some(at(2)),
                ..recall("")
            }),
        ),
    ];
    for (func, payload, asked) in cases {
        let ledger = FakeLedger::default();
        let sent = send(&ledger, ActorClass::Human, func, &payload).await;
        assert!(sent.is_ok(), "{func:?} {payload}: {sent:?}");
        assert_eq!(ledger.asked(), [asked], "{func:?} {payload}");
    }
}

/// catches: a rule that is missing, that blames another field, or that is checked only once
/// the ledger has been asked.
#[tokio::test]
async fn bad_input_is_refused_on_its_field_before_the_ledger() {
    use ActorClass::{Agent, Human};
    use MemHostFn::*;

    let agent = [
        // Names one belief field in an assertion and in a successor alike.
        ("text", json!({})),
        ("text", json!({ "text": null })),
        ("text", json!({ "text": " \t" })),
        ("text", json!({ "text": 5 })),
        ("method", json!({ "text": "t", "method": "llm-synthesis" })),
        ("method", json!({ "text": "t", "method": "external-tool" })),
        ("method", json!({ "text": "t", "method": "guess" })),
        ("evidence", json!({ "text": "t", "evidence": "a" })),
        ("evidence", json!({ "text": "t", "evidence": ["a", 5] })),
        ("evidence", json!({ "text": "t", "evidence": ["a", " "] })),
        ("evidence", json!({ "text": "t", "evidence": ["a", "a"] })),
        ("confidence", json!({ "text": "t", "confidence": "high" })),
        ("confidence", json!({ "text": "t", "confidence": 1.1 })),
        ("valid_from", json!({ "text": "t", "valid_from": "today" })),
        (
            "valid_to",
            json!({
                "text": "t",
                "valid_from": "2026-03-02T00:00:00Z", "valid_to": "2026-03-02T00:00:00Z",
            }),
        ),
        ("visibility", json!({ "text": "t", "visibility": "shared" })),
        ("tier", json!({ "text": "t", "tier": "user-stated" })),
        ("run_id", json!({ "text": "t", "run_id": RunId::new() })),
        ("actor", json!({ "text": "t", "actor": "root" })),
        ("class", json!({ "text": "t", "class": "human" })),
        ("source", json!({ "text": "t", "source": "Manual" })),
        ("occurred_at", json!({ "text": "t", "occurred_at": "x" })),
        (
            "recorded_from",
            json!({ "text": "t", "recorded_from": "x" }),
        ),
    ];
    let mut cases = vec![
        (Human, Assert, json!({ "text": "t" }), "method"),
        (
            Human,
            End,
            json!({ "id": "b", "successor": { "text": "t" } }),
            "successor.method",
        ),
        (Agent, Observe, json!("t"), "payload"),
        (Agent, Observe, json!({ "text": "" }), "text"),
        (
            Agent,
            Observe,
            json!({ "text": "t", "actor": "root" }),
            "actor",
        ),
        (
            Agent,
            Observe,
            json!({ "text": "t", "event_time": 5 }),
            "event_time",
        ),
        (
            Agent,
            Assert,
            json!({ "text": "t", "proceed": true, "replaces": "b" }),
            "proceed",
        ),
        (
            Agent,
            Assert,
            json!({ "text": "t", "proceed": 1 }),
            "proceed",
        ),
        (
            Agent,
            Assert,
            json!({ "text": "t", "replaces": " " }),
            "replaces",
        ),
        (Agent, End, json!({}), "id"),
        (Agent, End, json!({ "id": "" }), "id"),
        (
            Agent,
            End,
            json!({ "id": "b", "max_tier": "llm" }),
            "max_tier",
        ),
        (
            Agent,
            End,
            json!({ "id": "b", "successor": [] }),
            "successor",
        ),
        (
            Agent,
            End,
            json!({ "id": "b", "same_claim": true }),
            "same_claim",
        ),
        (
            Agent,
            End,
            json!({
                "id": "b", "same_claim": true, "successor": { "text": "t" },
                "effective_at": "2026-03-02T00:00:00Z",
            }),
            "same_claim",
        ),
        (
            Agent,
            End,
            json!({
                "id": "b", "effective_at": "2026-03-02T00:00:00Z",
                "successor": { "text": "t", "valid_from": "2026-03-03T00:00:00Z" },
            }),
            "successor.valid_from",
        ),
        (Agent, Ingest, json!({ "candidates": [] }), "messages"),
        (
            Agent,
            Ingest,
            json!({ "messages": { "text": "m" }, "candidates": [] }),
            "messages",
        ),
        (
            Agent,
            Ingest,
            json!({ "messages": ["m"], "candidates": [] }),
            "messages[0]",
        ),
        (
            Agent,
            Ingest,
            json!({ "messages": [{ "text": "m" }, { "text": "n", "role": "user" }] }),
            "messages[1].role",
        ),
        (
            Agent,
            Ingest,
            json!({ "messages": [{ "text": "m", "at": "noon" }] }),
            "messages[0].at",
        ),
        (Agent, Withdraw, json!({ "id": " " }), "id"),
        (Agent, Withdraw, json!({ "id": "e", "reason": 5 }), "reason"),
        (
            Agent,
            Withdraw,
            json!({ "id": "e", "kind": "ending" }),
            "kind",
        ),
        (Agent, Contest, json!({}), "claims"),
        (Agent, Contest, json!({ "claims": ["a"] }), "claims"),
        (Agent, Contest, json!({ "claims": ["a", "a"] }), "claims"),
        (Agent, Contest, json!({ "claims": ["a", ""] }), "claims"),
        (
            Agent,
            Contest,
            json!({ "claims": ["a", "b"], "why": "x" }),
            "why",
        ),
        (
            Agent,
            RestsOn,
            json!({ "resting": "", "assumptions": ["a"] }),
            "resting",
        ),
        (Agent, RestsOn, json!({ "resting": "r" }), "assumptions"),
        (
            Agent,
            RestsOn,
            json!({ "resting": "r", "assumptions": [] }),
            "assumptions",
        ),
        (
            Agent,
            RestsOn,
            json!({ "resting": "r", "assumptions": ["r"] }),
            "assumptions",
        ),
        (
            Agent,
            RestsOn,
            json!({ "resting": "r", "assumptions": ["a", " "] }),
            "assumptions",
        ),
        (
            Agent,
            RestsOn,
            json!({ "resting": "r", "assumptions": ["a"], "source": "x" }),
            "source",
        ),
        (Agent, Recall, json!({ "text": " " }), "text"),
        (Agent, Recall, json!({}), "text"),
        (
            Agent,
            Recall,
            json!({ "text": "q", "max_chunks": 0 }),
            "max_chunks",
        ),
        (
            Agent,
            Recall,
            json!({ "text": "q", "max_chunks": 2.5 }),
            "max_chunks",
        ),
        (
            Agent,
            Recall,
            json!({ "text": "q", "min_tier": "axiom" }),
            "min_tier",
        ),
        (
            Agent,
            Recall,
            json!({ "text": "q", "as_of": "yesterday" }),
            "as_of",
        ),
        (Agent, Recall, json!({ "text": "q", "actor": "x" }), "actor"),
        (Agent, Observations, json!({ "run_id": "x" }), "run_id"),
    ];
    for (field, more, candidate) in [
        ("method", json!({ "method": "human-assertion" }), json!({})),
        ("visibility", json!({ "visibility": "all" }), json!({})),
        ("candidates[0].method", json!({}), json!({ "method": "x" })),
        ("candidates[0].from", json!({}), json!({ "from": null })),
        ("candidates[0].from", json!({}), json!({ "from": 0 })),
        ("candidates[0].from", json!({}), json!({ "from": [0.5] })),
        ("candidates[0].from", json!({}), json!({ "from": [-1] })),
        ("candidates[0].from", json!({}), json!({ "from": ["0"] })),
        // The request's own rule, whose field comes through.
        ("candidates[0].from", json!({}), json!({ "from": [1] })),
    ] {
        let over = |mut base: Value, with: Value| {
            let fields = with.as_object().unwrap().clone();
            base.as_object_mut().unwrap().extend(fields);
            base
        };
        let candidate = over(json!({ "text": "c", "from": [0] }), candidate);
        let payload = json!({ "messages": [{ "text": "m" }], "candidates": [candidate] });
        for class in [Agent, Human] {
            cases.push((class, Ingest, over(payload.clone(), more.clone()), field));
        }
    }
    let successors = agent.clone().map(|(field, draft)| {
        (
            json!({ "id": "b", "successor": draft }),
            format!("successor.{field}"),
        )
    });
    for (payload, field) in &successors {
        cases.push((Agent, End, payload.clone(), field));
    }
    for (field, draft) in agent {
        cases.push((Agent, Assert, draft, field));
    }
    for (class, func, payload, field) in cases {
        let ledger = FakeLedger::default();
        let sent = send(&ledger, class, func, &payload).await;
        match sent {
            Err(MemCallError::Input(e)) => {
                assert_eq!(e.field, field, "{func:?} {payload}: {e}");
            }
            other => panic!("{func:?} {payload}: expected a refusal of {field}, got {other:?}"),
        }
        assert_eq!(ledger.asked(), [], "{func:?} {payload}");
    }
}

/// catches: a reply that loses an id a caller needs to withdraw or cite, or one that hides
/// that nothing was written, that a list was cut, or that a read after the commit failed.
#[tokio::test]
async fn a_reply_says_all_that_happened() {
    let duplicates = FakeLedger {
        asserted: Asserted::NearDuplicates(NearDuplicates {
            beliefs: vec![
                NearDuplicate {
                    id: "mem/bel/1".into(),
                    text: "same".into(),
                    similarity: 0.5,
                    retracted: None,
                },
                NearDuplicate {
                    id: "mem/bel/2".into(),
                    text: "was said".into(),
                    similarity: 0.25,
                    retracted: Some(Retraction {
                        edge: "mem/edge/2".into(),
                        ender: "alice".into(),
                        at: "2026-01-01T00:00:00Z".parse().unwrap(),
                        reason: Some("a guess".into()),
                        successor: Some("mem/bel/1".into()),
                    }),
                },
            ],
            more: false,
        }),
        ..FakeLedger::default()
    };
    let replaced = FakeLedger {
        asserted: Asserted::Replaced(ended()),
        ..FakeLedger::default()
    };
    let unread = FakeLedger {
        ended: Ended {
            successor: None,
            effective_at: None,
            undermined: Err("lost".into()),
            ..ended()
        },
        ..FakeLedger::default()
    };
    let restored = FakeLedger {
        withdrawn: Withdrawn {
            edge: "mem/edge/1".into(),
            kind: WithdrawnKind::Ending,
            restored: Some("mem/bel/old".into()),
            ended_successor: Some(("mem/bel/new".into(), "mem/edge/2".into())),
            undermined: Ok(UnderminedBeliefs {
                beliefs: vec![("mem/bel/x".into(), Undermined::Refuted)],
                more: false,
            }),
        },
        ..FakeLedger::default()
    };
    let near = |id: &str| NearDuplicates {
        beliefs: vec![NearDuplicate {
            id: id.into(),
            text: "same".into(),
            similarity: 0.5,
            retracted: None,
        }],
        more: true,
    };
    let written = |id: &str, related| CandidateOutcome::Written {
        id: id.into(),
        sources: ids(&["mem/ep/2", "mem/ep/1"]),
        related,
    };
    let ingested = FakeLedger {
        ingested: Mutex::new(Some(Ingested {
            results: vec![
                written(
                    "mem/bel/1",
                    Some(vec![Related {
                        id: "mem/bel/0".into(),
                        text: "like it".into(),
                        similarity: 0.5,
                    }]),
                ),
                written("mem/bel/2", Some(Vec::new())),
                written("mem/bel/3", None),
                CandidateOutcome::Similar(near("mem/bel/4")),
                CandidateOutcome::Failed(EpistemicError::Unreachable("gone".into())),
                CandidateOutcome::NotTried,
            ],
            uncited_messages: 3,
        })),
        ..FakeLedger::default()
    };
    let sources = json!(["mem/ep/2", "mem/ep/1"]);
    let assert = json!({ "text": "t" });
    let end = json!({ "id": "mem/bel/old" });
    let withdraw = json!({ "id": "mem/edge/1" });
    let undermined = json!([{ "id": "mem/bel/x", "undermined": "expired" }]);
    let cases = [
        (
            FakeLedger::default(),
            MemHostFn::Observe,
            json!({ "text": "t" }),
            json!({ "id": "mem/ep/1" }),
        ),
        (
            ingested,
            MemHostFn::Ingest,
            json!({
                "messages": [{ "text": "m" }], "candidates": [{ "text": "c", "from": [0] }],
            }),
            json!({
                "uncited_messages": 3,
                "results": [
                    {
                        "outcome": "written", "id": "mem/bel/1", "sources": sources,
                        "related": [{ "id": "mem/bel/0", "text": "like it", "similarity": 0.5 }],
                    },
                    { "outcome": "written", "id": "mem/bel/2", "sources": sources, "related": [] },
                    {
                        "outcome": "written", "id": "mem/bel/3", "sources": sources,
                        "related": null,
                    },
                    {
                        "outcome": "similar", "near_duplicates_more": true,
                        "near_duplicates": [{
                            "id": "mem/bel/4", "text": "same", "similarity": 0.5,
                            "retracted": null,
                        }],
                    },
                    {
                        "outcome": "failed",
                        "error": EpistemicError::Unreachable("gone".into()).to_string(),
                    },
                    { "outcome": "not-tried" },
                ],
            }),
        ),
        (
            FakeLedger::default(),
            MemHostFn::Assert,
            assert.clone(),
            json!({ "id": "mem/bel/new" }),
        ),
        (
            duplicates,
            MemHostFn::Assert,
            assert.clone(),
            json!({
                "near_duplicates": [
                    { "id": "mem/bel/1", "text": "same", "similarity": 0.5, "retracted": null },
                    {
                        "id": "mem/bel/2", "text": "was said", "similarity": 0.25,
                        "retracted": {
                            "edge_id": "mem/edge/2", "ender": "alice",
                            "at": "2026-01-01T00:00:00Z", "reason": "a guess",
                            "successor": "mem/bel/1",
                        },
                    },
                ],
                "near_duplicates_more": false,
            }),
        ),
        (
            replaced,
            MemHostFn::Assert,
            assert,
            json!({
                "id": "mem/bel/new",
                "replaced": {
                    "id": "mem/bel/old", "edge_id": "mem/edge/1",
                    "undermined": undermined, "undermined_more": true,
                },
            }),
        ),
        (
            FakeLedger::default(),
            MemHostFn::End,
            end.clone(),
            json!({
                "id": "mem/bel/old", "edge_id": "mem/edge/1", "successor": "mem/bel/new",
                "effective_at": "2026-03-05T00:00:00Z",
                "undermined": undermined, "undermined_more": true,
            }),
        ),
        (
            unread,
            MemHostFn::End,
            end,
            json!({
                "id": "mem/bel/old", "edge_id": "mem/edge/1", "successor": null,
                "effective_at": null,
                "undermined": null, "undermined_more": false, "undermined_error": "lost",
            }),
        ),
        (
            FakeLedger::default(),
            MemHostFn::Withdraw,
            withdraw.clone(),
            json!({
                "edge_id": "mem/edge/1", "kind": "rests-on", "restored": null,
                "ended_successor": null, "undermined": [], "undermined_more": false,
            }),
        ),
        (
            restored,
            MemHostFn::Withdraw,
            withdraw,
            json!({
                "edge_id": "mem/edge/1", "kind": "ending", "restored": "mem/bel/old",
                "ended_successor": { "id": "mem/bel/new", "edge_id": "mem/edge/2" },
                "undermined": [{ "id": "mem/bel/x", "undermined": "refuted" }],
                "undermined_more": false,
            }),
        ),
        (
            FakeLedger::default(),
            MemHostFn::Contest,
            json!({ "claims": ["a", "b"] }),
            json!({ "anomaly": "mem/anom/1", "edge_id": "mem/edge/1" }),
        ),
        (
            FakeLedger::default(),
            MemHostFn::RestsOn,
            json!({ "resting": "r", "assumptions": ["a", "b"] }),
            json!({
                "resting": "r",
                "edges": [
                    { "edge_id": "edge of a", "assumption": "a" },
                    { "edge_id": "edge of b", "assumption": "b" },
                ],
            }),
        ),
        (
            FakeLedger::default(),
            MemHostFn::Recall,
            json!({ "text": "q" }),
            json!({ "chunks": [{
                "id": "mem/bel/1", "text": "seen", "score": 0.5, "matched_identifiers": ["q1"],
            }] }),
        ),
    ];
    for (ledger, func, payload, reply) in cases {
        let sent = send(&ledger, ActorClass::Agent, func, &payload).await;
        assert_eq!(sent.unwrap(), reply, "{func:?} {payload}");
    }
}

/// catches: a list with a call of another run, or one that shows what a call exchanged.
#[tokio::test]
async fn observations_are_the_runs_own_calls() {
    let ledger = FakeLedger::default();
    let (mine, other) = (run(ActorClass::Agent), run(ActorClass::Agent));
    let call = |function: &str, outcome| ObservationDraft {
        extension: "x".into(),
        function: function.into(),
        args_digest: "sha256:a".into(),
        result_digest: "sha256:r".into(),
        result_size: 2,
        outcome,
        summary: json!({ "secret": 1 }),
    };
    let first = mine.push_observation(call("f", CallOutcome::Ok));
    let second = mine.push_observation(call("g", CallOutcome::Error));
    other.push_observation(call("h", CallOutcome::Ok));
    mine.mark_persisted(std::slice::from_ref(&first));

    let listed = dispatch(&ledger, &ledger, &mine, MemHostFn::Observations, &json!({})).await;
    assert_eq!(
        listed.unwrap(),
        json!([
            { "id": first, "extension": "x", "function": "f", "outcome": "ok" },
            { "id": second, "extension": "x", "function": "g", "outcome": "error" },
        ])
    );
}

/// The callback over `ledger` for `ctx`, whose other extensions answer with their name.
fn callback(ledger: &Arc<FakeLedger>, ctx: &RunContext) -> ExtensionCallback {
    let base: ExtensionCallback = Arc::new(|extension, _, _| Ok(json!({ "base": extension })));
    ledger_extension_callback(
        ctx.clone(),
        "db".into(),
        ledger.clone(),
        ledger.clone(),
        base,
    )
}

/// catches: a call that runs as anyone but the host's run, or outside its scratch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_acts_for_the_run_the_host_minted() {
    for class in [ActorClass::Human, ActorClass::Agent] {
        let ledger = Arc::new(FakeLedger::default());
        let ctx = run(class);
        let call = callback(&ledger, &ctx);
        call(MEM, "observe", json!({ "text": "t" })).unwrap();
        call(MEM, "recall", json!({ "text": "q" })).unwrap();
        let asked = ledger.asked.lock().unwrap();
        assert_eq!(asked.len(), 2);
        for (seen, _) in asked.iter() {
            assert_eq!(seen, &ctx);
            assert!(Arc::ptr_eq(&seen.scratch, &ctx.scratch));
        }
    }
}

/// catches: a refusal whose reason never reaches the guest, or a memory call that another
/// extension gets to answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_callback_answers_every_memory_call_itself() {
    let ledger = Arc::new(FakeLedger {
        denies: true,
        ..FakeLedger::default()
    });
    let call = callback(&ledger, &run(ActorClass::Agent));
    assert_eq!(
        call(MEM, "observe", json!({ "text": "t" })),
        Err("entrenchment violation: not yours".to_string())
    );
    assert_eq!(
        call(MEM, "observe", json!({ "text": "" })),
        Err("invalid input: text must not be blank".to_string())
    );
    let unknown = call(MEM, "derive", json!({ "text": "t" })).unwrap_err();
    assert!(
        unknown.contains("derive") && unknown.contains("assert"),
        "{unknown}"
    );
    assert_eq!(call("x", "observe", json!({})), Ok(json!({ "base": "x" })));
}
