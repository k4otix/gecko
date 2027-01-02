//! Raw rows, written past the ledger's operations, for tests that need a history no
//! operation has written yet or none would write.

use gecko_extension_api::ledger::{ActorClass, Audience, CallOutcome, Method};
use gecko_extension_api::{DateTime, EpistemicError, GraphStore, GraphValue, GraphWrite, MemId};

use super::{Db, at};

/// The recorded time of a row that names none, below every real stamp.
pub const CREATED: &str = "2026-01-01T00:00:00Z";

/// Who wrote a row: the actor and class of its run, and its stamp. Rows by the same actor
/// and class share a run.
#[derive(Debug, Clone, Copy)]
pub struct By<'a> {
    pub actor: &'a str,
    pub class: ActorClass,
    pub created: DateTime,
}

impl Default for By<'_> {
    fn default() -> Self {
        Self {
            actor: "seeder",
            class: ActorClass::Human,
            created: at(CREATED),
        }
    }
}

/// `actor` as a human, at [`CREATED`].
pub fn by(actor: &str) -> By<'_> {
    By {
        actor,
        ..By::default()
    }
}

impl By<'_> {
    pub fn class(self, class: ActorClass) -> Self {
        Self { class, ..self }
    }

    pub fn created(self, created: DateTime) -> Self {
        Self { created, ..self }
    }

    fn run(&self) -> String {
        format!("seed-{}-{}", self.actor, self.class.as_str())
    }
}

/// A belief; its owner is the actor of `by`.
#[derive(Debug, Clone, Copy)]
pub struct Belief<'a> {
    pub id: &'a str,
    /// What it says; its id when `None`.
    pub text: Option<&'a str>,
    pub by: By<'a>,
    pub visibility: Audience,
    pub method: Method,
    pub from: DateTime,
    pub to: Option<DateTime>,
    pub confidence: Option<f64>,
}

impl Default for Belief<'_> {
    /// A team belief a human stated, holding from [`CREATED`] on. It has no usable id.
    fn default() -> Self {
        Self {
            id: "",
            text: None,
            by: By::default(),
            visibility: Audience::Team,
            method: Method::HumanAssertion,
            from: at(CREATED),
            to: None,
            confidence: None,
        }
    }
}

/// One row. An id a row refers to must be in the graph or in an earlier row of the call.
#[derive(Debug, Clone, Copy)]
pub enum Row<'a> {
    Belief(Belief<'a>),
    Episode {
        id: &'a str,
        by: By<'a>,
    },
    /// An episode that says when it happened and who may see it.
    Message {
        id: &'a str,
        by: By<'a>,
        visibility: Audience,
        said: DateTime,
    },
    Observation {
        id: &'a str,
        by: By<'a>,
        outcome: CallOutcome,
    },
    Derivation {
        derived: &'a str,
        sources: &'a [&'a str],
    },
    Ending {
        edge: &'a str,
        by: By<'a>,
        ended: &'a str,
        successor: Option<&'a str>,
        effective_at: Option<DateTime>,
        same_claim: bool,
    },
    RestsOn {
        edge: &'a str,
        by: By<'a>,
        resting: &'a str,
        assumption: &'a str,
    },
    Contradiction {
        edge: &'a str,
        by: By<'a>,
        /// The id of the anomaly written with it, owned by the actor of `by`.
        anomaly: &'a str,
        claims: &'a [&'a str],
    },
    Withdrawal {
        /// The edge withdrawn.
        edge: &'a str,
        by: By<'a>,
    },
    Retrieval {
        id: &'a str,
        by: By<'a>,
        surfaced: &'a [&'a str],
    },
}

impl Row<'_> {
    fn by(&self) -> Option<By<'_>> {
        match self {
            Row::Belief(belief) => Some(belief.by),
            Row::Derivation { .. } => None,
            Row::Episode { by, .. }
            | Row::Message { by, .. }
            | Row::Observation { by, .. }
            | Row::Ending { by, .. }
            | Row::RestsOn { by, .. }
            | Row::Contradiction { by, .. }
            | Row::Withdrawal { by, .. }
            | Row::Retrieval { by, .. } => Some(*by),
        }
    }
}

const BELIEF: &[&str] = &["belief"];
/// What a belief can cite or assume.
const SUPPORT: &[&str] = &["belief", "episode"];

/// One op under construction: its parameters, match and insert.
struct Op {
    vars: Vec<String>,
    decls: Vec<String>,
    row: Vec<GraphValue>,
    matches: String,
    insert: String,
}

impl Op {
    fn by(by: &By<'_>) -> Self {
        let mut op = Self::plain();
        op.string("rid", &by.run());
        op.string("aid", by.actor);
        op.datetime("created", by.created);
        op.matches = "$run isa doc-run, has run-id == $rid; $ag isa agent, has agent-id == $aid; \
                      let $at = $created; "
            .into();
        op
    }

    fn plain() -> Self {
        Self {
            vars: Vec::new(),
            decls: Vec::new(),
            row: Vec::new(),
            matches: String::new(),
            insert: String::new(),
        }
    }

    fn string(&mut self, name: &str, value: &str) {
        self.vars.push(name.into());
        self.decls.push(format!("${name}: string"));
        self.row.push(value.into());
    }

    fn datetime(&mut self, name: &str, value: DateTime) {
        self.vars.push(name.into());
        self.decls.push(format!("${name}: datetime"));
        self.row.push(GraphValue::Datetime(value));
    }

    /// Matches the item `id`, of one of `types`, as `${var}`.
    fn item(&mut self, var: &str, types: &[&str], id: &str) {
        self.string(&format!("{var}id"), id);
        let types: Vec<String> = types
            .iter()
            .map(|label| format!("{{ ${var} isa {label}; }}"))
            .collect();
        self.matches.push_str(&format!(
            "${var} has concept-id == ${var}id; {}; ",
            types.join(" or ")
        ));
    }

    /// Matches `ids`, each of one of `types`, and returns them as players of `role`, each
    /// behind a comma.
    fn players(&mut self, role: &str, types: &[&str], ids: &[&str]) -> String {
        let mut players = String::new();
        for (i, id) in ids.iter().enumerate() {
            let var = format!("{role}{i}");
            self.item(&var, types, id);
            players.push_str(&format!(", {role}: ${var}"));
        }
        players
    }

    /// Inserts a memory item of type `label` with its run, owner and visibility.
    fn insert_item(&mut self, label: &str, id: &str, visibility: Audience, attributes: &str) {
        self.string("id", id);
        self.string("vis", visibility.as_str());
        self.insert.push_str(&format!(
            "$x isa {label}, has concept-id == $id, has created-at == $created{attributes}; \
             source-link (memory: $x, origin: $run); \
             ownership (owned: $x, owner: $ag), has visibility == $vis; "
        ));
    }

    /// Inserts the edge `edge` of type `label` between `players`, which start with a comma.
    fn insert_edge(&mut self, label: &str, edge: &str, players: &str, attributes: &str) {
        self.string("edge", edge);
        self.insert.push_str(&format!(
            "{label} (run: $run{players}), has edge-id == $edge, \
             has created-at == $created{attributes}; "
        ));
    }

    fn write(self) -> GraphWrite {
        let query = format!(
            "given {};\nmatch {}\ninsert {}",
            self.decls.join(", "),
            self.matches,
            self.insert
        );
        GraphWrite::single(query, self.vars, self.row).expecting(1)
    }
}

fn row_op(row: &Row<'_>) -> GraphWrite {
    match row {
        Row::Belief(belief) => {
            let mut op = Op::by(&belief.by);
            op.string("method", belief.method.as_str());
            op.string("text", belief.text.unwrap_or(belief.id));
            op.datetime("from", belief.from);
            let mut attributes =
                ", has title == $text, has method == $method, has valid-from == $from".to_string();
            if let Some(to) = belief.to {
                op.datetime("to", to);
                attributes.push_str(", has valid-to == $to");
            }
            if let Some(confidence) = belief.confidence {
                op.vars.push("confidence".into());
                op.decls.push("$confidence: double".into());
                op.row.push(GraphValue::Double(confidence));
                attributes.push_str(", has confidence == $confidence");
            }
            op.insert_item("belief", belief.id, belief.visibility, &attributes);
            op.write()
        }
        Row::Episode { id, by } => {
            let mut op = Op::by(by);
            let attributes = ", has title == $id, has event-time == $created";
            op.insert_item("episode", id, Audience::Private, attributes);
            op.write()
        }
        Row::Message {
            id,
            by,
            visibility,
            said,
        } => {
            let mut op = Op::by(by);
            op.datetime("said", *said);
            let attributes = ", has title == $id, has event-time == $said";
            op.insert_item("episode", id, *visibility, attributes);
            op.write()
        }
        Row::Observation { id, by, outcome } => {
            let mut op = Op::by(by);
            op.string("outcome", outcome.as_str());
            op.insert_item(
                "observation",
                id,
                Audience::Private,
                ", has title == $id, has event-time == $created, has call-extension \"probe\", \
                 has call-function \"check\", has call-outcome == $outcome, has args-digest \"a\", \
                 has result-digest \"r\", has result-size 1, has call-summary \"null\"",
            );
            op.write()
        }
        Row::Derivation { derived, sources } => {
            let mut op = Op::plain();
            op.item("d", BELIEF, derived);
            let sources = op.players("source", SUPPORT, sources);
            op.insert = format!("derivation (derived: $d{sources});");
            op.write()
        }
        Row::Ending {
            edge,
            by,
            ended,
            successor,
            effective_at,
            same_claim,
        } => {
            let mut op = Op::by(by);
            let mut players = op.players("ended", BELIEF, &[ended]);
            if let Some(successor) = successor {
                players.push_str(&op.players("successor", BELIEF, &[successor]));
            }
            let mut attributes = String::new();
            if let Some(effective_at) = effective_at {
                op.datetime("effective", *effective_at);
                attributes.push_str(", has effective-at == $effective");
            }
            if *same_claim {
                attributes.push_str(", has same-claim true");
            }
            op.insert_edge("ending", edge, &players, &attributes);
            op.write()
        }
        Row::RestsOn {
            edge,
            by,
            resting,
            assumption,
        } => {
            let mut op = Op::by(by);
            let players = op.players("resting", BELIEF, &[resting])
                + &op.players("assumption", SUPPORT, &[assumption]);
            op.insert_edge("rests-on", edge, &players, "");
            op.write()
        }
        Row::Contradiction {
            edge,
            by,
            anomaly,
            claims,
        } => {
            let mut op = Op::by(by);
            let claims = op.players("claim", BELIEF, claims);
            op.insert_item("anomaly", anomaly, Audience::Private, "");
            op.insert_edge("contradiction", edge, &format!(", hub: $x{claims}"), "");
            op.write()
        }
        Row::Withdrawal { edge, by } => {
            let mut op = Op::by(by);
            op.string("edge", edge);
            op.matches.push_str("$e has edge-id == $edge; ");
            op.insert = "withdrawal (withdrawn: $e, run: $run), has created-at == $created;".into();
            op.write()
        }
        Row::Retrieval { id, by, surfaced } => {
            let mut op = Op::by(by);
            let items = op.players("item", BELIEF, surfaced);
            op.insert_item(
                "retrieval-event",
                id,
                Audience::Private,
                ", has event-time == $created",
            );
            for item in items.split(", ").filter(|item| !item.is_empty()) {
                op.insert
                    .push_str(&format!("surfaced (surfacer: $x, {item}); "));
            }
            op.write()
        }
    }
}

impl Db {
    /// Writes `rows` in order and in one transaction, with the runs and agents they name.
    /// The head is raised to the greatest stamp among them, as an import has to leave it.
    pub async fn seed(&self, rows: &[Row<'_>]) {
        self.try_seed(rows).await.expect("seed the rows");
    }

    /// [`Db::seed`], for rows the schema may refuse.
    pub async fn try_seed(&self, rows: &[Row<'_>]) -> Result<(), EpistemicError> {
        let mut ops = Vec::new();
        let writers: Vec<By<'_>> = rows.iter().filter_map(Row::by).collect();
        for by in &writers {
            let mut run = Op::by(by);
            run.string("class", by.class.as_str());
            let given = format!("given {};\n", run.decls.join(", "));
            for put in [
                "put $run isa doc-run, has run-id == $rid, has run-actor == $aid, \
                 has actor-class == $class, has run-kind \"manual\";",
                "put $ag isa agent, has agent-id == $aid;",
            ] {
                ops.push(GraphWrite::single(
                    format!("{given}{put}"),
                    run.vars.clone(),
                    run.row.clone(),
                ));
            }
        }
        ops.extend(rows.iter().map(row_op));
        if let Some(latest) = writers.iter().map(|by| by.created).max() {
            ops.push(GraphWrite::single(
                "given $to: datetime;
                 match $h isa ledger-head, has last-stamp $l; $l < $to;
                 update $h has last-stamp == $to;",
                vec!["to".into()],
                vec![GraphValue::Datetime(latest)],
            ));
        }
        self.store.write(&ops).await.map(drop)
    }

    /// Seeds beliefs by `ids`, all with the defaults of [`Belief`].
    pub async fn seed_beliefs(&self, ids: &[&str]) {
        let rows: Vec<Row<'_>> = ids
            .iter()
            .map(|id| {
                Row::Belief(Belief {
                    id,
                    ..Belief::default()
                })
            })
            .collect();
        self.seed(&rows).await;
    }
}

/// The id `id`.
pub fn mem(id: &str) -> MemId {
    MemId::new(id)
}
