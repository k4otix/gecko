//! The sample playbook that draws beliefs from messages, as it ships: a real run on live
//! TypeDB (`localhost:1729`), and a server on this computer in place of the model.

mod common;

use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};

use common::*;
use gecko_runtime::{
    BeliefListOpts, Cited, ConnectionSource, Database, GeckoRuntime, RunOpts, RunOutcome, Tier,
};
use gecko_semantic_index::StubEmbedder;
use serde_json::{Value, json};

const PLAYBOOK: &str = "playbooks/extract_beliefs";

struct Request {
    /// The first line and the headers, in lower case.
    head: Vec<String>,
    body: String,
}

/// What the model's server does with one request.
enum Answer {
    /// Answers with this status and body.
    Send(u16, String),
    /// Reads the request and closes the connection.
    HangUp,
}

/// The model's server: it gives the answers it was handed, in order, and keeps each request.
struct Model {
    port: u16,
    answers: Arc<Mutex<VecDeque<Answer>>>,
    requests: Arc<Mutex<Vec<Request>>>,
}

impl Model {
    fn start() -> Model {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let model = Model {
            port: listener.local_addr().unwrap().port(),
            answers: Arc::default(),
            requests: Arc::default(),
        };
        let (answers, requests) = (Arc::clone(&model.answers), Arc::clone(&model.requests));
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut reader = BufReader::new(&stream);
                let mut head = Vec::new();
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line.trim().is_empty() {
                        break;
                    }
                    head.push(line.trim().to_lowercase());
                }
                let length = head
                    .iter()
                    .find_map(|line| line.strip_prefix("content-length: "))
                    .map_or(0, |n| n.parse().unwrap());
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                let body = String::from_utf8(body).unwrap();
                requests.lock().unwrap().push(Request { head, body });
                match answers.lock().unwrap().pop_front() {
                    Some(Answer::Send(status, body)) => write!(
                        stream,
                        "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .unwrap(),
                    Some(Answer::HangUp) => {}
                    None => panic!("a request that no test expects"),
                }
            }
        });
        model
    }

    /// The requests since the last call.
    fn asked(&self) -> Vec<Request> {
        std::mem::take(&mut self.requests.lock().unwrap())
    }
}

/// The shipped playbook in a database of its own, its connection approved, and its model.
struct Rig {
    model: Model,
    db: Database,
    _files: tempfile::TempDir,
    _cleanup: Cleanup,
}

impl Rig {
    async fn new(prefix: &str, meaning: bool) -> Rig {
        let model = Model::start();
        let files = tempfile::tempdir().unwrap();
        let table = format!(
            "[connection.model]\nurl = \"http://127.0.0.1:{}/v1\"\nmethods = [\"POST\"]\n",
            model.port
        );
        std::fs::write(files.path().join("gecko.toml"), table).unwrap();
        let rt = GeckoRuntime::builder(config(meaning.then_some("stub")), conn(LIVE))
            .with_connections(ConnectionSource::Files {
                config: files.path().join("gecko.toml"),
                dir: Ok(files.path().join("own")),
            })
            .build();
        if meaning {
            assert!(rt.set_embedder(Arc::new(Meaning(StubEmbedder::new(1024)))));
        }
        let (db, cleanup) = fresh(&rt, prefix).await;
        let db = as_actor(&db, "human:owner");
        let bundle = Path::new(env!("CARGO_MANIFEST_DIR")).join("../sample-bundle");
        db.sync_okf(&bundle).await.expect("sync");
        let shown = db.playbook(PLAYBOOK).await.expect("the playbook");
        let switch = shown.permissions.iter().find(|p| p.scope == "http:model");
        let review = switch.expect("declared").review.clone().expect("a review");
        db.set_playbook_permission(PLAYBOOK, "http:model", true, Some(&review))
            .await
            .expect("turn on");
        Rig {
            model,
            db,
            _files: files,
            _cleanup: cleanup,
        }
    }

    /// Runs the playbook on `args`; the model gives `answers`.
    async fn run(&self, args: Value, answers: impl IntoIterator<Item = Answer>) -> RunOutcome {
        *self.model.answers.lock().unwrap() = answers.into_iter().collect();
        let opts = RunOpts::mcp().with_args(args.as_object().cloned());
        self.db.run_playbook(PLAYBOOK, opts).await.expect("a run")
    }

    /// The output of a run that succeeds on one answer, which names `facts`.
    async fn drawn(&self, messages: Value, facts: Value) -> Value {
        let run = self
            .run(json!({ "messages": messages }), [facts_answer(&facts)])
            .await;
        assert!(run.execution.success(), "{facts}: {run:?}");
        assert_eq!(self.model.asked().len(), 1, "{facts}");
        run.execution.output
    }

    /// The memory items stored: beliefs, and the messages they cite.
    async fn items(&self) -> usize {
        rows(&self.db, "match $x isa memory-item;").await
    }
}

/// The answer of a server like OpenAI's, whose model wrote `content` and stopped for `finish`.
fn answer(content: &Value, finish: &str) -> Answer {
    let message = json!({ "role": "assistant", "content": content });
    let body = json!({ "choices": [{ "message": message, "finish_reason": finish }] });
    Answer::Send(200, body.to_string())
}

fn facts_answer(facts: &Value) -> Answer {
    answer(&json!(json!({ "facts": facts }).to_string()), "stop")
}

fn said(texts: &[&str]) -> Value {
    texts.iter().map(|text| json!({ "text": text })).collect()
}

/// The texts of the candidates in an output, with what became of each.
fn outcomes(output: &Value) -> Vec<(&str, &str)> {
    let results = output["results"].as_array().expect("results").iter();
    results
        .map(|r| (r["text"].as_str().unwrap(), r["outcome"].as_str().unwrap()))
        .collect()
}

/// Why a run failed.
fn error_of(run: &RunOutcome) -> &str {
    let failure = run
        .execution
        .failure()
        .unwrap_or_else(|| panic!("no failure: {run:?}"));
    &failure.message
}

/// catches: a candidate that is shared, or shared because an argument says so; one without the
/// message it came from; a request that some server refuses for its form, or that leaves out who
/// said what and when.
#[tokio::test(flavor = "multi_thread")]
async fn the_facts_of_a_conversation_become_private_candidates() {
    let rig = Rig::new("gecko_extract", false).await;
    let args = json!({
        "messages": [
            { "text": "Lunch?", "author": "ana" },
            { "text": "Staging moved to Postgres 17.", "author": "ben", "at": "2026-12-01T10:00:00Z" },
            { "text": "Backups run at 02:00." },
        ],
        "visibility": "team",
    });
    let facts = json!([
        { "text": "The staging database runs Postgres 17.", "from": [1, 1] },
        // What the model adds of its own goes no further.
        { "text": " Backups run at 02:00. ", "from": [2, 1], "confidence": 1, "visibility": "team" },
    ]);
    let run = rig.run(args, [facts_answer(&facts)]).await;
    assert!(run.execution.success(), "{run:?}");
    let output = &run.execution.output;
    let texts = [
        "The staging database runs Postgres 17.",
        "Backups run at 02:00.",
    ];
    assert_eq!(outcomes(output), texts.map(|text| (text, "written")));
    let count = |key: &str| {
        output[key]
            .as_u64()
            .unwrap_or_else(|| panic!("{key}: {output}"))
    };
    let counts = [
        "written",
        "similar",
        "failed",
        "not_tried",
        "left_out",
        "uncited_messages",
    ];
    assert_eq!(counts.map(count), [2, 0, 0, 0, 0, 1]);
    assert_eq!(output["results"][0]["from"], json!([1]));

    let page = rig
        .db
        .belief_list(BeliefListOpts {
            cites: Some(Cited::Episode),
            messages: true,
            ..BeliefListOpts::default()
        })
        .await
        .expect("beliefs");
    let mut rows = page.page.beliefs;
    rows.sort_by_key(|row| std::cmp::Reverse(row.row.text.clone()));
    let staging = "ben: Staging moved to Postgres 17.";
    let cited = [vec![staging], vec![staging, "Backups run at 02:00."]];
    assert_eq!(rows.len(), 2);
    for ((row, text), cited) in rows.iter().zip(texts).zip(cited) {
        assert_eq!(row.row.text.as_deref(), Some(text));
        assert_eq!(row.row.entrenchment, Tier::Llm, "{text}");
        let messages = row.messages.as_ref().expect("messages");
        let mut heard: Vec<&str> = messages.iter().map(|m| m.text.as_str()).collect();
        heard.sort_by_key(|text| *text != staging);
        assert_eq!(heard, cited, "{text}");
    }
    let other = as_actor(&rig.db, "agent:other");
    let seen = other.belief_list(BeliefListOpts::default()).await.unwrap();
    assert_eq!(seen.page.beliefs.len(), 0, "private");

    let asked = rig.model.asked();
    assert_eq!(asked.len(), 1);
    let Request { head, body } = &asked[0];
    assert_eq!(head[0], "post /v1/chat/completions http/1.1");
    assert!(
        head.contains(&"content-type: application/json".into()),
        "{head:?}"
    );
    // A model writes the fields in the order of the schema, and finds the sources of a fact
    // better once it has written the fact.
    let first = |key: &str| body.find(key).unwrap_or_else(|| panic!("{key}: {body}"));
    assert!(
        first(r#""text":{"type""#) < first(r#""from":{"type""#),
        "{body}"
    );
    let request: Value = serde_json::from_str(body).unwrap();
    let fact = json!({
        "type": "object",
        "properties": {
            "text": { "type": "string" },
            "from": { "type": "array", "items": { "type": "integer" } },
        },
        "required": ["text", "from"],
        "additionalProperties": false,
    });
    assert_eq!(
        request["response_format"],
        json!({ "type": "json_schema", "json_schema": {
            "name": "facts",
            "strict": true,
            "schema": {
                "type": "object",
                "properties": { "facts": { "type": "array", "items": fact } },
                "required": ["facts"],
                "additionalProperties": false,
            },
        }})
    );
    assert!(request["model"].is_string(), "{request}");
    assert_eq!(request["messages"][0]["role"], "system");
    let sent: Value =
        serde_json::from_str(request["messages"][1]["content"].as_str().unwrap()).unwrap();
    assert_eq!(
        sent,
        json!([
            { "n": 0, "author": "ana", "text": "Lunch?" },
            { "n": 1, "author": "ben", "at": "2026-12-01T10:00:00Z", "text": "Staging moved to Postgres 17." },
            { "n": 2, "text": "Backups run at 02:00." },
        ])
    );
}

/// catches: an answer that is cut, or no answer to the question, taken for one; a request sent
/// twice; and a conversation or an answer quoted in an error or a log, which other actors read.
#[tokio::test(flavor = "multi_thread")]
async fn an_answer_that_cannot_be_used_writes_nothing() {
    let rig = Rig::new("gecko_extract_bad", false).await;
    let good = json!(json!({ "facts": [{ "text": "zebra", "from": [0] }] }).to_string());
    let wrote = |content: Value| answer(&content, "stop");
    for (sent, cause) in [
        (Answer::Send(500, "zebra".into()), "answered 500"),
        (Answer::Send(200, "zebra".into()), "is not JSON"),
        (Answer::Send(200, r#"["zebra"]"#.into()), "no choice"),
        (Answer::Send(200, r#"{"choices": []}"#.into()), "no choice"),
        (answer(&good, "length"), "did not finish"),
        (wrote(Value::Null), "wrote no text"),
        (wrote(json!("zebra: none")), "is not JSON"),
        (wrote(json!("null")), "no list of facts"),
        (wrote(json!(r#"{"facts": "zebra"}"#)), "no list of facts"),
        (Answer::HangUp, "no answer"),
    ] {
        let run = rig
            .run(json!({ "messages": said(&["the giraffe"]) }), [sent])
            .await;
        let error = error_of(&run);
        assert!(error.contains(cause), "{cause}: {error}");
        for told in run.execution.logs.iter().map(String::as_str).chain([error]) {
            for secret in ["zebra", "giraffe"] {
                assert!(!told.contains(secret), "{cause}: {told}");
            }
        }
        assert_eq!(rig.model.asked().len(), 1, "{cause}");
    }
    assert_eq!(rig.items().await, 0);
}

/// catches: one bad fact that loses the good ones with it, or that pushes them out of the 20
/// that are kept.
#[tokio::test(flavor = "multi_thread")]
async fn a_bad_fact_is_left_out_alone() {
    let rig = Rig::new("gecko_extract_facts", false).await;
    let texts: Vec<String> = (0..22).map(|n| format!("message {n}")).collect();
    let messages: Value = said(&texts.iter().map(String::as_str).collect::<Vec<_>>());
    let from = |from: Value| json!({ "text": "bad", "from": from });
    let text = |text: Value| json!({ "text": text, "from": [0] });
    let bad = json!([
        null,
        "bad",
        json!({ "from": [0] }),
        text(json!(5)),
        text(json!("  ")),
        text(json!("two\nlines")),
        text(json!("two\u{2028}lines")),
        text(json!("reads \u{202e}backwards")),
        text(json!("hides \u{200b}a space")),
        text(json!("x".repeat(301))),
        json!({ "text": "bad" }),
        from(json!([])),
        from(json!(3)),
        from(json!([22])),
        from(json!([-1])),
        from(json!([1.5])),
        from(json!(["0"])),
        from(json!([0, 99])),
        from((0..21).collect()),
    ]);
    let count = bad.as_array().unwrap().len();
    let longest = "y".repeat(300);
    let good = [json!({ "text": longest, "from": (0..20).collect::<Vec<_>>() })];
    let facts: Value = bad
        .as_array()
        .unwrap()
        .iter()
        .chain(&good)
        .cloned()
        .collect();
    let output = rig.drawn(messages.clone(), facts).await;
    assert_eq!(outcomes(&output), [(longest.as_str(), "written")]);
    assert_eq!(output["left_out"], count);
    assert_eq!(rig.items().await, 21, "a belief and the messages it cites");

    let many = |good: usize| -> Value {
        let bad = std::iter::repeat_n(json!(null), 20);
        bad.chain((0..good).map(|n| json!({ "text": format!("fact {n}"), "from": [n] })))
            .collect()
    };
    let output = rig.drawn(messages.clone(), many(21)).await;
    let kept: Vec<String> = (0..20).map(|n| format!("fact {n}")).collect();
    let kept: Vec<_> = kept.iter().map(|text| (text.as_str(), "written")).collect();
    assert_eq!(outcomes(&output), kept);
    assert_eq!(output["left_out"], 21);

    let before = rig.items().await;
    let output = rig.drawn(messages, json!([])).await;
    assert_eq!(
        (outcomes(&output), &output["uncited_messages"]),
        (vec![], &json!(22))
    );
    assert_eq!(rig.items().await, before);
}

/// catches: messages sent to the model that are then refused, or that it cannot read whole.
#[tokio::test(flavor = "multi_thread")]
async fn a_conversation_that_cannot_be_used_is_not_sent() {
    let rig = Rig::new("gecko_extract_refused", false).await;
    let one = |message: Value| json!({ "messages": [{ "text": "ok" }, message] });
    // A lowercase letter counts 1 and the rest of the conversation around the text 61.
    let long = |text: String| json!({ "messages": [{ "text": text }] });
    for (args, cause) in [
        (json!({}), "no messages"),
        (json!({ "messages": [] }), "no messages"),
        (json!({ "messages": "hi" }), "no messages"),
        (json!({ "messages": said(&["m"; 101]) }), "at most 100"),
        (one(json!("giraffe")), "messages[1]"),
        (one(json!({ "author": "ben" })), "messages[1].text"),
        (one(json!({ "text": " " })), "messages[1].text"),
        (
            one(json!({ "text": "m", "author": "" })),
            "messages[1].author",
        ),
        (
            one(json!({ "text": "m", "author": "a\nb" })),
            "messages[1].author",
        ),
        (one(json!({ "text": "m", "at": "noon" })), "messages[1].at"),
        (
            one(json!({ "text": "m", "at": "2026-13-01T00:00:00Z" })),
            "messages[1].at",
        ),
        (
            one(json!({ "text": "m", "at": "2026-02-29T00:00:00Z" })),
            "messages[1].at",
        ),
        (
            one(json!({ "text": "m", "at": "2026-12-01T24:00:00Z" })),
            "messages[1].at",
        ),
        (
            one(json!({ "text": "m", "at": ["2026-12-01T00:00:00Z"] })),
            "messages[1].at",
        ),
        (one(json!({ "text": "\u{85}" })), "messages[1].text"),
        (one(json!({ "text": "m", "role": "user" })), "messages[1]"),
        (long("x".repeat(4_940)), "5001"),
        (long("7".repeat(1_235)), "5001"),
        (long("é".repeat(1_235)), "5001"),
        (long("🦎".repeat(618)), "5005"),
    ] {
        let run = rig.run(args, []).await;
        let error = error_of(&run);
        assert!(error.contains(cause), "{cause}: {error}");
        assert!(!error.contains("giraffe"), "{error}");
        assert_eq!(rig.model.asked().len(), 0, "{cause}");
    }
    let times = [
        "2024-02-29T23:59:59.123456Z",
        "2026-12-01T10:00:00.5+05:30",
        "2026-12-31t10:00:00z",
    ];
    let timed: Value = times
        .map(|at| json!({ "text": "m", "at": at }))
        .into_iter()
        .collect();
    let output = rig
        .drawn(timed, json!([{ "text": "f", "from": [0, 1, 2] }]))
        .await;
    assert_eq!(outcomes(&output), [("f", "written")]);
    let longest = json!([{ "text": "x".repeat(4_939) }]);
    rig.drawn(longest, json!([])).await;
}

/// catches: a correction that is dropped without a word, since it reads like what is held; and
/// a reply that names things otherwise than MCP and HTTP do.
#[tokio::test(flavor = "multi_thread")]
async fn a_candidate_like_a_held_belief_is_shown_beside_it() {
    let rig = Rig::new("gecko_extract_similar", true).await;
    let held = assert(&agent(&rig.db, "human:owner"), "backups run daily", &[]).await;
    let facts = json!([
        { "text": "backups run daily", "from": [0] },
        { "text": "the office is shut", "from": [1] },
    ]);
    let output = rig.drawn(said(&["daily", "shut"]), facts).await;
    let expected = [
        ("backups run daily", "similar"),
        ("the office is shut", "written"),
    ];
    assert_eq!(outcomes(&output), expected);
    let similar = &output["results"][0];
    assert_eq!(similar["near_duplicates"][0]["id"], held);
    assert_eq!(similar["from"], json!([0]));
    assert_eq!(
        (&output["written"], &output["similar"]),
        (&json!(1), &json!(1))
    );

    // The same operation as every other surface has, so the same reply but for the candidate.
    let session = agent(&rig.db, "human:owner");
    for (text, shown) in [("backups run daily", 0), ("the door is open", 1)] {
        let direct = session.ingest(ingest_opts(text, None)).await.unwrap();
        let direct = serde_json::to_value(&direct.results[0]).unwrap();
        let mut keys: Vec<&String> = direct.as_object().unwrap().keys().collect();
        let (own, given) = (
            ["from", "text"].map(String::from),
            &output["results"][shown],
        );
        keys.extend(&own);
        keys.sort();
        assert_eq!(given["outcome"], direct["outcome"]);
        assert_eq!(given.as_object().unwrap().keys().collect::<Vec<_>>(), keys);
    }
}
