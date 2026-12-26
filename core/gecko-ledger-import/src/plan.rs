//! What a run ledger holds for an [`Export`]: the mapping, with nothing written yet.
//!
//! A row that has no place stops the import. Only the kinds in [`DROPPED`] are left out.

use std::collections::{BTreeSet, HashMap};

use gecko_extension_api::DateTime;
use gecko_extension_api::ledger::{ActorClass, Audience, Method, Tier};

use crate::{Entity, Error, Export, Player, Relation, Report, Result};

mod row;
use row::{Fields, id_of, ids, ids_of, is, name, one, players, text};

/// The kinds an import leaves out, and why.
const DROPPED: [(&str, &str); 4] = [
    ("retrieval-event", "the retrieval ledger is not imported"),
    ("surfaced", "the retrieval ledger is not imported"),
    ("informs-synthesis", "the retrieval ledger is not imported"),
    ("prediction-resolution", "a run ledger has no predictions"),
];

/// The relations of the old schema that are mapped one by one, or have no place at all. Any
/// other relation is an extension's.
const OWN: [&str; 10] = [
    "ownership",
    "source-link",
    "derivation",
    "belief-validity",
    "supersession",
    "retraction",
    "rests-on",
    "contradiction",
    "pivot",
    "resolves",
];

/// The rows to write. Within each list they are in the order they were recorded.
#[derive(Debug, Default)]
pub(crate) struct Plan {
    pub(crate) agents: Vec<String>,
    pub(crate) runs: Vec<Run>,
    pub(crate) episodes: Vec<Episode>,
    pub(crate) beliefs: Vec<Belief>,
    pub(crate) derivations: Vec<Derivation>,
    pub(crate) endings: Vec<Ending>,
    pub(crate) rests_on: Vec<RestsOn>,
    pub(crate) contradictions: Vec<Contradiction>,
    pub(crate) extension_edges: Vec<Relation>,
    /// The greatest stamp of any row, where the head goes; `None` when nothing has one.
    pub(crate) head: Option<DateTime>,
    pub(crate) report: Report,
}

#[derive(Debug)]
pub(crate) struct Run {
    pub(crate) id: String,
    pub(crate) actor: String,
    pub(crate) class: ActorClass,
    pub(crate) kind: String,
    pub(crate) event_time: Option<DateTime>,
    pub(crate) concept: Option<String>,
    pub(crate) tools: Vec<String>,
}

/// What every memory item has.
#[derive(Debug)]
pub(crate) struct Item {
    pub(crate) id: String,
    pub(crate) owner: String,
    pub(crate) audience: Audience,
    pub(crate) created: DateTime,
    pub(crate) origins: Vec<Origin>,
}

/// One link of an item to what it came from.
#[derive(Debug, Clone)]
pub(crate) struct Origin {
    pub(crate) kind: Option<String>,
    pub(crate) players: Vec<Player>,
}

#[derive(Debug)]
pub(crate) struct Episode {
    pub(crate) item: Item,
    pub(crate) text: String,
    pub(crate) event_time: DateTime,
}

#[derive(Debug)]
pub(crate) struct Belief {
    pub(crate) item: Item,
    pub(crate) text: String,
    pub(crate) method: Method,
    pub(crate) confidence: Option<f64>,
    pub(crate) from: DateTime,
    pub(crate) to: Option<DateTime>,
}

#[derive(Debug)]
pub(crate) struct Derivation {
    pub(crate) derived: String,
    pub(crate) sources: Vec<String>,
}

/// What every edge that can be withdrawn has.
#[derive(Debug)]
pub(crate) struct Edge {
    pub(crate) id: String,
    pub(crate) run: String,
    pub(crate) created: DateTime,
}

#[derive(Debug)]
pub(crate) struct Ending {
    pub(crate) edge: Edge,
    pub(crate) ended: String,
    pub(crate) successor: Option<String>,
    pub(crate) effective_at: Option<DateTime>,
    pub(crate) same_claim: bool,
    pub(crate) reason: Option<String>,
}

#[derive(Debug)]
pub(crate) struct RestsOn {
    pub(crate) edge: Edge,
    pub(crate) resting: String,
    pub(crate) assumption: String,
}

/// An anomaly with its contradiction.
#[derive(Debug)]
pub(crate) struct Contradiction {
    pub(crate) item: Item,
    pub(crate) edge: Edge,
    pub(crate) claims: Vec<String>,
}

/// One row of a belief's history in the old store: the world window, and the recorded one.
type Interval = (DateTime, Option<DateTime>, DateTime, Option<DateTime>);

/// Why one row has no place.
type Placed<T> = std::result::Result<T, String>;

/// Maps `export`, or names every row that has no place.
pub(crate) fn plan(export: &Export) -> Result<Plan> {
    let mut planner = Planner::new(export);
    planner.run();
    if planner.problems.is_empty() {
        Ok(planner.plan)
    } else {
        Err(Error::Unplaceable(planner.problems))
    }
}

struct Planner<'a> {
    export: &'a Export,
    entities: HashMap<&'a str, &'a Entity>,
    relations: HashMap<&'a str, Vec<&'a Relation>>,
    /// The ownership of each item.
    owners: HashMap<&'a str, Vec<&'a Relation>>,
    /// The source-links of each item.
    origins: HashMap<&'a str, Vec<&'a Relation>>,
    plan: Plan,
    problems: Vec<String>,
}

impl<'a> Planner<'a> {
    fn new(export: &'a Export) -> Self {
        let mut relations: HashMap<&str, Vec<&Relation>> = HashMap::new();
        for relation in &export.relations {
            relations.entry(&relation.kind).or_default().push(relation);
        }
        let by_player = |kind: &str, role: &str| {
            let mut found: HashMap<&str, Vec<&Relation>> = HashMap::new();
            for relation in relations.get(kind).into_iter().flatten() {
                for id in ids(relation, role) {
                    found.entry(id).or_default().push(relation);
                }
            }
            found
        };
        Self {
            export,
            entities: export.entities.iter().map(|e| (&*e.id, e)).collect(),
            owners: by_player("ownership", "owned"),
            origins: by_player("source-link", "memory"),
            relations,
            plan: Plan::default(),
            problems: Vec::new(),
        }
    }

    fn run(&mut self) {
        for (kind, n) in self.export.counts() {
            self.plan.report.kind(&kind).read = n;
        }
        self.known_kinds();
        self.endings();
        self.items();
        self.derivations();
        self.rests_on();
        self.agents_and_runs();
        self.order();
        for (kind, n) in [
            ("agent", self.plan.agents.len()),
            ("doc-run", self.plan.runs.len()),
            ("episode", self.plan.episodes.len()),
            ("belief", self.plan.beliefs.len()),
            ("anomaly", self.plan.contradictions.len()),
            ("contradiction", self.plan.contradictions.len()),
            ("derivation", self.plan.derivations.len()),
            ("rests-on", self.plan.rests_on.len()),
        ] {
            if n > 0 {
                self.plan.report.kind(kind).written = n as u64;
            }
        }
    }

    /// Tallies what is dropped, takes over the extensions' edges and refuses the kinds that
    /// have no place.
    fn known_kinds(&mut self) {
        let kinds = ["belief", "episode", "anomaly", "agent", "doc-run"];
        let mut unknown = BTreeSet::new();
        for entity in &self.export.entities {
            match dropped(&entity.kind) {
                Some(why) => self.plan.report.kind(&entity.kind).drop(why),
                None if kinds.contains(&&*entity.kind) => {}
                None => {
                    unknown.insert(format!("{} `{}`: no such kind", entity.kind, entity.id));
                }
            }
        }
        for relation in &self.export.relations {
            let kind = &*relation.kind;
            if let Some(why) = dropped(kind) {
                self.plan.report.kind(kind).drop(why);
            } else if kind == "pivot" || kind == "resolves" {
                unknown.insert(format!("{}: no such kind", name(relation)));
            } else if !OWN.contains(&kind) {
                let gone = relation.players.iter().find(|p| dropped(&p.kind).is_some());
                if let Some(player) = gone {
                    unknown.insert(format!(
                        "{}: it links a {}, which is not imported",
                        name(relation),
                        player.kind
                    ));
                    continue;
                }
                self.plan.report.kind(kind).written += 1;
                self.plan.extension_edges.push(relation.clone());
            }
        }
        self.problems.extend(unknown);
    }

    /// Maps every row of the relation `kind` by `map`, noting those that have no place.
    fn each(&mut self, kind: &str, mut map: impl FnMut(&mut Self, &'a Relation) -> Placed<()>) {
        for relation in self.relations.get(kind).cloned().unwrap_or_default() {
            if let Err(why) = map(self, relation) {
                self.problems.push(format!("{}: {why}", name(relation)));
            }
        }
    }

    /// Supersessions and retractions.
    fn endings(&mut self) {
        self.each("supersession", |this, relation| {
            let mut attrs = Fields::new(&relation.attrs);
            let successor = one(relation, "superseding", "belief")?;
            let mode = attrs.string("supersession-mode")?;
            let effective_at = attrs.optional_datetime("effective-at")?;
            let same_claim = attrs.optional_boolean("same-claim")?.unwrap_or(false);
            let how = match (mode, effective_at) {
                ("correction", None) => "a correction became an ending with no effective time",
                ("world-change", Some(_)) => {
                    "a world change became an ending at its effective time"
                }
                _ => {
                    return Err(format!(
                        "its mode is {mode}, but its effective time {effective_at:?}"
                    ));
                }
            };
            if same_claim && effective_at.is_some() {
                return Err("a world change marked as the same claim".into());
            }
            let ending = Ending {
                edge: this.edge(this.run_of(successor)?, attrs.datetime("created-at")?),
                ended: one(relation, "superseded", "belief")?.to_owned(),
                successor: Some(successor.to_owned()),
                effective_at,
                same_claim,
                reason: attrs.optional_string("supersession-reason")?,
            };
            attrs.done()?;
            this.end(&relation.kind, ending, how);
            Ok(())
        });
        self.each("retraction", |this, relation| {
            let mut attrs = Fields::new(&relation.attrs);
            let run = one(relation, "run", "doc-run")?;
            this.wrote(run, one(relation, "retractor", "agent")?)?;
            let ending = Ending {
                edge: this.edge(run, attrs.datetime("created-at")?),
                ended: one(relation, "retracted", "belief")?.to_owned(),
                successor: None,
                effective_at: None,
                same_claim: false,
                reason: attrs.optional_string("retraction-reason")?,
            };
            attrs.done()?;
            this.end(
                &relation.kind,
                ending,
                "a retraction became an ending with no successor",
            );
            Ok(())
        });
        let mut seen = BTreeSet::new();
        for ending in &self.plan.endings {
            if !seen.insert(&*ending.ended) {
                self.problems
                    .push(format!("belief `{}`: it ended twice", ending.ended));
            }
        }
    }

    fn end(&mut self, kind: &str, ending: Ending, how: &str) {
        self.plan.endings.push(ending);
        let tally = self.plan.report.kind(kind);
        tally.written += 1;
        tally.change(how);
    }

    /// Beliefs, episodes and anomalies, with their owners, origins and contradictions.
    fn items(&mut self) {
        for kind in ["ownership", "source-link", "belief-validity"] {
            self.each(kind, |this, relation| {
                let role = match &*relation.kind {
                    "ownership" => "owned",
                    "source-link" => "memory",
                    _ => "subject",
                };
                let [player] = players(relation, role)[..] else {
                    return Err(format!("it has not exactly one {role}"));
                };
                let tally = this.plan.report.kind(&relation.kind);
                match dropped(&player.kind) {
                    Some(why) => tally.drop(why),
                    None if role == "subject" => {
                        tally.drop("the belief's window and ending say the same");
                    }
                    None => tally.written += 1,
                }
                Ok(())
            });
        }
        let derivations = self.by_id("derivation", "derived");
        let intervals = self.by_id("belief-validity", "subject");
        let contradictions = self.by_id("contradiction", "hub");
        let endings: HashMap<String, (DateTime, Option<DateTime>)> = self
            .plan
            .endings
            .iter()
            .map(|e| (e.ended.clone(), (e.edge.created, e.effective_at)))
            .collect();
        let none = Vec::new();
        for entity in &self.export.entities {
            let id = &*entity.id;
            let placed = match &*entity.kind {
                "episode" => self.episode(entity),
                "belief" => self.belief(
                    entity,
                    derivations.get(id).unwrap_or(&none),
                    intervals.get(id).unwrap_or(&none),
                    endings.get(id).copied(),
                ),
                "anomaly" => self.anomaly(entity, contradictions.get(id).unwrap_or(&none)),
                _ => Ok(()),
            };
            if let Err(why) = placed {
                self.problems.push(format!("{} `{id}`: {why}", entity.kind));
            }
        }
    }

    /// The relations of `kind` by the id of each player of `role`.
    fn by_id(&self, kind: &str, role: &str) -> HashMap<&'a str, Vec<&'a Relation>> {
        let mut found: HashMap<&str, Vec<&Relation>> = HashMap::new();
        for relation in self.relations.get(kind).into_iter().flatten() {
            for id in ids(relation, role) {
                found.entry(id).or_default().push(relation);
            }
        }
        found
    }

    /// The owner, audience and origins of item `id`, whose stamp is `created`.
    fn item(&mut self, id: &str, kind: &str, created: DateTime) -> Placed<Item> {
        let [ownership] = self.owners.get(id).map_or(&[][..], Vec::as_slice) else {
            return Err("it has not exactly one ownership".into());
        };
        let mut attrs = Fields::new(&ownership.attrs);
        let visibility = attrs.optional_string("visibility")?;
        attrs.done()?;
        let audience = match visibility.as_deref() {
            None | Some("private") => Audience::Private,
            Some(wide) if kind != "belief" => {
                return Err(format!(
                    "its visibility is {wide}; only a belief can be shared"
                ));
            }
            Some("team") => Audience::Team,
            Some("shared") => {
                let tally = self.plan.report.kind(kind);
                tally.change("visibility shared became team");
                Audience::Team
            }
            Some(other) => return Err(format!("its visibility is {other}")),
        };
        let owner = one(ownership, "owner", "agent")?.to_owned();
        let mut origins = Vec::new();
        for link in self.origins.get(id).into_iter().flatten() {
            let mut attrs = Fields::new(&link.attrs);
            let kind = attrs.optional_string("origin-kind")?;
            attrs.done()?;
            for run in ids_of(link, "origin", "doc-run") {
                self.wrote(run, &owner)?;
            }
            origins.push(Origin {
                kind,
                players: players(link, "origin").into_iter().cloned().collect(),
            });
        }
        Ok(Item {
            id: id.to_owned(),
            owner,
            audience,
            created,
            origins,
        })
    }

    fn episode(&mut self, entity: &Entity) -> Placed<()> {
        let mut attrs = Fields::new(&entity.attrs);
        let created = attrs.datetime("ingest-time")?;
        let episode = Episode {
            text: attrs.string("title")?.to_owned(),
            event_time: attrs.datetime("event-time")?,
            item: self.item(&entity.id, "episode", created)?,
        };
        attrs.leave(&["half-life-hours"]);
        attrs.leave(&ACTIVATION);
        attrs.done()?;
        self.plan.episodes.push(episode);
        Ok(())
    }

    fn belief(
        &mut self,
        entity: &Entity,
        derivations: &[&Relation],
        intervals: &[&Relation],
        ending: Option<(DateTime, Option<DateTime>)>,
    ) -> Placed<()> {
        let mut attrs = Fields::new(&entity.attrs);
        let confidence = attrs.optional_double("confidence")?;
        let (from, to, created) = window(intervals, ending)?;
        let stated = match derivations {
            [] => None,
            [derivation] => {
                let mut attrs = Fields::new(&derivation.attrs);
                let method = attrs.string("derivation-method")?;
                if attrs.optional_double("confidence")? != confidence {
                    return Err("its derivation has another confidence".into());
                }
                attrs.done()?;
                Some(method)
            }
            _ => return Err("it has several derivations".into()),
        };
        let method = self.method(attrs.string("entrenchment")?, stated)?;
        let belief = Belief {
            text: attrs.string("title")?.to_owned(),
            method,
            confidence,
            from,
            to,
            item: self.item(&entity.id, "belief", created)?,
        };
        attrs.leave(&["belief-state", "retrieval-provenance", "embedding-model"]);
        attrs.leave(&ACTIVATION);
        attrs.done()?;
        self.plan.beliefs.push(belief);
        Ok(())
    }

    /// The method of a belief of tier `tier`, whose derivation, if it has one, states
    /// `stated`. The tier decides: it is what every rule of authority went by, and not every
    /// belief has a derivation. The two disagree on a belief of tier `inferred`, which no
    /// method gives; on any other, one of them would be lost.
    fn method(&mut self, tier: &str, stated: Option<&str>) -> Placed<Method> {
        let method = match tier {
            "axiom" | "user-stated" => Method::HumanAssertion,
            "tool-derived" => Method::ExternalTool,
            "inferred" | "llm" => Method::LlmSynthesis,
            _ => return Err(format!("its tier is {tier}")),
        };
        let tally = self.plan.report.kind("belief");
        if let Some(stated) = stated {
            let kept = match stated {
                "human-assertion" => Method::HumanAssertion,
                "external-tool"
                | "type-join"
                | "cardinality"
                | "functional-dependency"
                | "type-db-function" => Method::ExternalTool,
                "llm-synthesis" => Method::LlmSynthesis,
                _ => return Err(format!("its method is {stated}")),
            };
            if kept != method && tier != "inferred" {
                return Err(format!(
                    "its tier is {tier} but its method {stated}, and a method decides the tier"
                ));
            }
            if stated != method.as_str() {
                tally.change(format!("method {stated} became {}", method.as_str()));
            }
        }
        if matches!(tier, "axiom" | "inferred") {
            tally.change(format!("tier {tier} became method {}", method.as_str()));
        }
        Ok(method)
    }

    fn anomaly(&mut self, entity: &Entity, contradictions: &[&Relation]) -> Placed<()> {
        let [contradiction] = contradictions else {
            return Err("it is not the hub of exactly one contradiction".into());
        };
        let mut attrs = Fields::new(&contradiction.attrs);
        let created = attrs.datetime("created-at")?;
        attrs.done()?;
        let mut attrs = Fields::new(&entity.attrs);
        attrs.leave(&ACTIVATION);
        attrs.done()?;
        let mut claims = Vec::new();
        for claim in players(contradiction, "claim") {
            claims.push(id_of(claim, &["belief"])?.to_owned());
        }
        let row = Contradiction {
            edge: self.edge(self.run_of(&entity.id)?, created),
            item: self.item(&entity.id, "anomaly", created)?,
            claims,
        };
        self.plan.contradictions.push(row);
        Ok(())
    }

    fn derivations(&mut self) {
        self.each("derivation", |this, relation| {
            let sources = players(relation, "source")
                .into_iter()
                .map(|p| id_of(p, &["belief", "episode"]).map(str::to_owned))
                .collect::<Placed<_>>()?;
            this.plan.derivations.push(Derivation {
                derived: one(relation, "derived", "belief")?.to_owned(),
                sources,
            });
            Ok(())
        });
    }

    /// One edge for each pair: the first declaration of a pair stands.
    fn rests_on(&mut self) {
        self.each("rests-on", |this, relation| {
            let mut attrs = Fields::new(&relation.attrs);
            let created = attrs.datetime("created-at")?;
            attrs.done()?;
            let run = one(relation, "run", "doc-run")?;
            this.wrote(run, one(relation, "declarer", "agent")?)?;
            let resting = one(relation, "resting", "belief")?;
            let assumptions = players(relation, "assumption");
            if assumptions.len() > 1 {
                let tally = this.plan.report.kind("rests-on");
                tally.change("a declaration of several assumptions became one edge for each");
            }
            for assumption in assumptions {
                let assumption = id_of(assumption, &["belief", "episode"])?;
                if assumption == resting {
                    return Err("a belief does not rest on itself".into());
                }
                let edge = RestsOn {
                    edge: this.edge(run, created),
                    resting: resting.to_owned(),
                    assumption: assumption.to_owned(),
                };
                this.plan.rests_on.push(edge);
            }
            Ok(())
        });
        self.plan.rests_on.sort_by_cached_key(|r| {
            let Edge { created, run, .. } = &r.edge;
            (
                *created,
                r.resting.clone(),
                r.assumption.clone(),
                run.clone(),
            )
        });
        let mut declared = BTreeSet::new();
        let tally = self.plan.report.kinds.entry("rests-on".into());
        let mut again = 0;
        self.plan.rests_on.retain(|r| {
            let first = declared.insert((r.resting.clone(), r.assumption.clone()));
            again += u64::from(!first);
            first
        });
        if again > 0 {
            let why = "the assumption was declared before, and one edge stands for a pair";
            *tally.or_default().dropped.entry(why.into()).or_default() += again;
        }
    }

    fn agents_and_runs(&mut self) {
        for entity in &self.export.entities {
            let mut attrs = Fields::new(&entity.attrs);
            let placed = match &*entity.kind {
                "agent" => attrs
                    .done()
                    .map(|()| self.plan.agents.push(entity.id.clone())),
                "doc-run" => self.doc_run(&entity.id, attrs),
                _ => Ok(()),
            };
            if let Err(why) = placed {
                self.problems
                    .push(format!("{} `{}`: {why}", entity.kind, entity.id));
            }
        }
    }

    fn doc_run(&mut self, id: &str, mut attrs: Fields<'_>) -> Placed<()> {
        let actor = match attrs.optional_string("run-actor")? {
            Some(actor) => actor,
            None => {
                let writers = self.writers_of(id);
                let [writer] = Vec::from_iter(writers)[..] else {
                    return Err("nothing says which actor it ran as".into());
                };
                let tally = self.plan.report.kind("doc-run");
                tally.change("a run with no actor took the one owner of what it wrote");
                writer.to_owned()
            }
        };
        let kind = match attrs.optional_string("run-kind")? {
            Some(kind) => kind,
            None => {
                let kinds = self.origin_kinds_of(id);
                let [kind] = Vec::from_iter(kinds)[..] else {
                    return Err("nothing says what kind of run it was".into());
                };
                let tally = self.plan.report.kind("doc-run");
                tally.change("a run with no kind took the origin kind of what it wrote");
                kind.to_owned()
            }
        };
        let class = self.class_of(id, &kind);
        let run = Run {
            id: id.to_owned(),
            actor,
            class,
            event_time: attrs.optional_datetime("event-time")?,
            concept: attrs.optional_string("run-concept")?,
            tools: attrs.strings("run-tool")?,
            kind,
        };
        attrs.done()?;
        self.plan.report.kind("doc-run").change(format!(
            "class {} given to a run of kind {}",
            class.as_str(),
            run.kind
        ));
        self.plan.runs.push(run);
        Ok(())
    }

    /// The old store does not say with whose authority a run wrote. A manual write came from
    /// the CLI or the server, so from a human, and every other kind of run is an agent's,
    /// unless it did what an agent could not: write or end a belief above the agent cap.
    fn class_of(&self, run: &str, kind: &str) -> ActorClass {
        let above = |id: &str| {
            let belief = self.plan.beliefs.iter().find(|b| b.item.id == id);
            belief.is_some_and(|b| Some(b.method.tier()) > ActorClass::Agent.cap())
        };
        let wrote = |b: &Belief| {
            b.method.tier() > Tier::ToolDerived
                && b.item
                    .origins
                    .iter()
                    .any(|o| o.players.iter().any(|p| is(p, "doc-run", run)))
        };
        let human = kind == "manual"
            || self.plan.beliefs.iter().any(wrote)
            || self
                .plan
                .endings
                .iter()
                .any(|e| e.edge.run == run && above(&e.ended));
        if human {
            ActorClass::Human
        } else {
            ActorClass::Agent
        }
    }

    /// The owners of what `run` wrote, and who ended a belief or declared a rests-on in it.
    fn writers_of(&self, run: &str) -> BTreeSet<&'a str> {
        let mut writers = BTreeSet::new();
        for (item, links) in &self.origins {
            if links
                .iter()
                .any(|link| ids_of(link, "origin", "doc-run").any(|id| id == run))
            {
                let owners = self.owners.get(item).into_iter().flatten();
                writers.extend(owners.flat_map(|o| ids(o, "owner")));
            }
        }
        for (kind, role) in [("retraction", "retractor"), ("rests-on", "declarer")] {
            for relation in self.relations.get(kind).into_iter().flatten() {
                if ids(relation, "run").any(|id| id == run) {
                    writers.extend(ids(relation, role));
                }
            }
        }
        writers
    }

    fn origin_kinds_of(&self, run: &str) -> BTreeSet<&'a str> {
        let links = self.relations.get("source-link").into_iter().flatten();
        links
            .filter(|link| ids_of(link, "origin", "doc-run").any(|id| id == run))
            .flat_map(|link| link.attrs.get("origin-kind").into_iter().flatten())
            .filter_map(text)
            .collect()
    }

    /// Checks that `actor` is the one `run` ran as: a run ledger reads the actor of a row off
    /// its run.
    fn wrote(&self, run: &str, actor: &str) -> Placed<()> {
        let recorded = self
            .entities
            .get(run)
            .and_then(|e| e.attrs.get("run-actor"));
        let other = match recorded.map(Vec::as_slice) {
            Some([recorded]) => text(recorded).filter(|r| *r != actor),
            _ => None,
        };
        match other {
            Some(other) => Err(format!(
                "`{actor}` wrote it in run `{run}`, which is `{other}`'s"
            )),
            None => Ok(()),
        }
    }

    /// The one run that wrote item `id`.
    fn run_of(&self, id: &str) -> Placed<&'a str> {
        let links = self.origins.get(id).into_iter().flatten();
        let runs: BTreeSet<&str> = links
            .flat_map(|link| ids_of(link, "origin", "doc-run"))
            .collect();
        match Vec::from_iter(runs)[..] {
            [run] => Ok(run),
            _ => Err(format!("`{id}` does not come from exactly one run")),
        }
    }

    /// An edge that [`Planner::order`] names.
    fn edge(&self, run: &str, created: DateTime) -> Edge {
        Edge {
            id: String::new(),
            run: run.to_owned(),
            created,
        }
    }

    /// Puts the rows in the order they were recorded and names the edges in that order.
    /// Rows of one stamp are in the order of their ids, so the same export always gives the
    /// same edge ids, and an edge id sorts as its stamp does.
    fn order(&mut self) {
        let plan = &mut self.plan;
        let by = |item: &Item| (item.created, item.id.clone());
        plan.episodes.sort_by_cached_key(|e| by(&e.item));
        plan.beliefs.sort_by_cached_key(|b| by(&b.item));
        plan.contradictions.sort_by_cached_key(|c| by(&c.item));
        plan.endings
            .sort_by_cached_key(|e| (e.edge.created, e.ended.clone()));
        let mut edges: Vec<(&mut Edge, String)> = Vec::new();
        edges.extend(
            plan.endings
                .iter_mut()
                .map(|e| (&mut e.edge, e.ended.clone())),
        );
        edges.extend(plan.rests_on.iter_mut().map(|r| {
            let pair = format!("{} {}", r.resting, r.assumption);
            (&mut r.edge, pair)
        }));
        edges.extend(
            plan.contradictions
                .iter_mut()
                .map(|c| (&mut c.edge, c.item.id.clone())),
        );
        edges.sort_by(|(a, x), (b, y)| (a.created, x).cmp(&(b.created, y)));
        for (n, (edge, _)) in edges.into_iter().enumerate() {
            let millis = u64::try_from(edge.created.timestamp_millis()).unwrap_or(0);
            edge.id = format!("mem/edge/{}", ulid::Ulid::from_parts(millis, n as u128));
        }
        let items = (plan.episodes.iter().map(|e| &e.item))
            .chain(plan.beliefs.iter().map(|b| &b.item))
            .map(|item| item.created);
        let edges = (plan.endings.iter().map(|e| &e.edge))
            .chain(plan.rests_on.iter().map(|r| &r.edge))
            .chain(plan.contradictions.iter().map(|c| &c.edge))
            .map(|edge| edge.created);
        plan.head = items.chain(edges).max();
    }
}

/// The attributes that only ranked a recall.
const ACTIVATION: [&str; 4] = ["salience", "base-activation", "access-count", "last-access"];

fn dropped(kind: &str) -> Option<&'static str> {
    DROPPED
        .iter()
        .find(|(k, _)| *k == kind)
        .map(|(_, why)| *why)
}

/// The window and the stamp of a belief with the validity rows `intervals`, which must be
/// just those that its `ending`, by its stamp and effective time, gives.
fn window(
    intervals: &[&Relation],
    ending: Option<(DateTime, Option<DateTime>)>,
) -> Placed<(DateTime, Option<DateTime>, DateTime)> {
    let mut rows: Vec<Interval> = Vec::new();
    for interval in intervals {
        let mut attrs = Fields::new(&interval.attrs);
        rows.push((
            attrs.datetime("valid-from")?,
            attrs.optional_datetime("valid-to")?,
            attrs.datetime("recorded-from")?,
            attrs.optional_datetime("recorded-to")?,
        ));
        attrs.done()?;
    }
    rows.sort_by_key(|&(from, to, since, until)| (since, from, to, until));
    let Some(&(from, to, created, _)) = rows.first() else {
        return Err("it has no validity row".into());
    };
    let mut given: Vec<Interval> = vec![(from, to, created, ending.map(|(at, _)| at))];
    if let Some((at, Some(effective_at))) = ending {
        given.push((from, Some(effective_at), at, None));
    }
    if rows != given {
        return Err(format!(
            "its validity rows are {}, but its window and ending give {}",
            shown(&rows),
            shown(&given)
        ));
    }
    Ok((from, to, created))
}

fn shown(rows: &[Interval]) -> String {
    let end = |at: Option<DateTime>| at.map_or("open".to_owned(), |at| at.to_rfc3339());
    let rows: Vec<String> = rows
        .iter()
        .map(|&(from, to, since, until)| {
            format!(
                "[{} to {}, recorded {} to {}]",
                from.to_rfc3339(),
                end(to),
                since.to_rfc3339(),
                end(until)
            )
        })
        .collect();
    rows.join(" ")
}

#[cfg(test)]
mod tests;
