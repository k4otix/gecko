//! What every source a reader may see says, as one model in memory.
//!
//! A record belongs to a [`Thing`]: the ATT&CK object it is, or else a group of records that
//! share ids. Which records share one carries on from record to record, so all of them are
//! loaded, in a number of reads that does not depend on how many there are.
//!
//! Only [`Intel`] reads records and statements. Each of its queries is given the sources that
//! the reader may see, so nothing of another source can reach a reply.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use chrono::{DateTime, Utc};
use gecko_extension_api::ledger::ActorClass;
use gecko_extension_api::{EpistemicError, GraphReader};
use serde_json::Value;

use super::labels::id_kind;
use super::resolve::{How, Match, marking_of, resolve};
use super::{FLOW, Marking, Record, When, is_step};
use crate::detect::{DetectError, datetime, field, opt_str, read, read_rows, strings};

/// Whether a reader may see restricted sources. It has no default: each surface says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Access {
    All,
    Unrestricted,
}

impl Access {
    /// What a caller of `class` may see: a person everything, and any other caller the
    /// restricted sources only when the owner's setting allows it.
    pub fn of(class: ActorClass, agents_read_restricted: bool) -> Access {
        if class == ActorClass::Human || agents_read_restricted {
            Access::All
        } else {
            Access::Unrestricted
        }
    }
}

/// A source that the reader may see.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceInfo {
    pub marking: Option<Marking>,
    pub imported_at: Option<DateTime<Utc>>,
}

/// A record without its long texts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordRow {
    pub key: String,
    /// The id of its source.
    pub source: String,
    /// The STIX type.
    pub kind: String,
    pub stix_id: Option<String>,
    pub attack_id: Option<String>,
    /// In upper case.
    pub cve_id: Option<String>,
    pub title: Option<String>,
    /// Sorted.
    pub other_names: Vec<String>,
    /// What an Attack Flow describes, as its file writes it.
    pub scope: Option<String>,
    /// The ATT&CK object it is; none when ATT&CK has its id only on another kind of object.
    pub matched: Option<Match>,
}

impl RecordRow {
    /// The id that names it in a reply.
    pub fn id(&self) -> &str {
        self.stix_id.as_deref().unwrap_or(&self.key)
    }

    /// Whether it is about others, as a report, a grouping or an Attack Flow.
    pub fn is_report(&self) -> bool {
        matches!(self.kind.as_str(), "report" | "grouping" | FLOW)
    }

    /// Whether it is a step of an Attack Flow, which only a read of the flow shows.
    pub fn is_step(&self) -> bool {
        is_step(&self.kind)
    }

    /// The ATT&CK id it has, when ATT&CK has replaced the object with that id.
    pub fn replaced_id(&self) -> Option<&str> {
        let matched = self.matched.as_ref()?;
        matched.replaced_by.as_ref()?;
        self.attack_id.as_deref().or(matched.attack_id.as_deref())
    }

    /// Its ATT&CK id as its source wrote it, then those that ATT&CK has for the object.
    pub fn attack_ids(&self) -> impl Iterator<Item = &str> {
        let matched = self.matched.iter();
        let ours = matched.flat_map(|m| {
            let by = m.replaced_by.iter().map(|by| &by.attack_id);
            m.attack_id.iter().chain(by)
        });
        self.attack_id.iter().chain(ours).map(String::as_str)
    }

    /// Whether what it is about is a [`Thing`], which another source can have too.
    fn is_of_a_thing(&self) -> bool {
        id_kind(&self.kind).is_some() || self.is_vulnerability()
    }

    /// Whether it is a vulnerability, which ATT&CK has none of.
    fn is_vulnerability(&self) -> bool {
        self.kind == "vulnerability"
    }

    /// The concept id of the ATT&CK object it counts as: the one that replaced it, if any.
    fn concept_id(&self) -> Option<&str> {
        let matched = self.matched.as_ref()?;
        let by = matched.replaced_by.as_ref().map(|by| &by.concept_id);
        Some(by.unwrap_or(&matched.concept_id))
    }
}

/// An ATT&CK object with the records that are it, or records that ATT&CK lacks and that share
/// ids.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Thing {
    /// The concept id; without one the least STIX id of its records, or else their least key.
    pub id: String,
    /// None when ATT&CK does not have it.
    pub concept_id: Option<String>,
    /// By source and key.
    pub records: Vec<RecordRow>,
}

impl Thing {
    /// What it is, by the kinds within which an ATT&CK id is one object's.
    pub fn kind(&self) -> ThingKind {
        let Some(first) = self.records.first() else {
            return ThingKind::Other;
        };
        match id_kind(&first.kind) {
            None if first.is_vulnerability() => ThingKind::Vulnerability,
            Some("actor") => ThingKind::Actor,
            Some("campaign") => ThingKind::Campaign,
            Some("software") => ThingKind::Software,
            Some("attack-pattern") => ThingKind::Technique,
            _ => ThingKind::Other,
        }
    }

    /// Whether ATT&CK has not retired it, or has replaced it. What ATT&CK lacks is live.
    pub fn is_live(&self) -> bool {
        let matched = self.records.iter().filter_map(|r| r.matched.as_ref());
        self.concept_id.is_none()
            || matched
                .clone()
                .any(|m| !m.retired || m.replaced_by.is_some())
    }

    /// ATT&CK's id of it, or else the first that a source gives.
    pub fn attack_id(&self) -> Option<&str> {
        self.records.iter().find_map(|r| match &r.matched {
            Some(m) => match &m.replaced_by {
                Some(by) => Some(by.attack_id.as_str()),
                None => m.attack_id.as_deref(),
            },
            None => r.attack_id.as_deref(),
        })
    }

    /// The first title that a source gives it.
    pub fn title(&self) -> Option<&str> {
        self.records.iter().find_map(|r| r.title.as_deref())
    }

    /// Every name that a source gives it, with the source.
    pub fn names(&self) -> impl Iterator<Item = (&str, &str)> {
        self.records.iter().flat_map(|r| {
            let names = r.title.iter().chain(&r.other_names);
            names.map(|name| (name.as_str(), r.source.as_str()))
        })
    }

    /// The sources that hold or name it, sorted.
    pub fn sources(&self) -> BTreeSet<&str> {
        self.records.iter().map(|r| r.source.as_str()).collect()
    }
}

/// What a thing is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThingKind {
    /// A group or a threat actor.
    Actor,
    Campaign,
    /// Malware or a tool.
    Software,
    Technique,
    Vulnerability,
    Other,
}

/// One relationship that a source states.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatementRow {
    pub key: String,
    pub stix_id: String,
    /// The id of the source that states it.
    pub source: String,
    pub verb: String,
    /// The key of the record it is about.
    pub subject: String,
    /// The key of the record it is related to.
    pub object: String,
}

/// What a source writes about a relationship.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StatementDetails {
    pub text: Option<String>,
    pub confidence: Option<i64>,
    pub from: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
}

/// What a source writes about an object.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecordDetails {
    pub description: Option<String>,
    pub author: Option<String>,
    pub published: Option<DateTime<Utc>>,
    pub value: IndicatorValue,
    pub valid_until: Option<DateTime<Utc>>,
}

/// What an indicator or an observable looks for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IndicatorValue {
    /// The type of `value`, as ATT&CK's sync names it.
    pub ioc_type: Option<String>,
    pub value: Option<String>,
    /// A STIX pattern.
    pub pattern: Option<String>,
}

impl IndicatorValue {
    /// The `type`, `value` and `pattern` of `row`.
    fn of(row: &Value) -> IndicatorValue {
        IndicatorValue {
            ioc_type: opt_str(row, "type"),
            value: opt_str(row, "value"),
            pattern: opt_str(row, "pattern"),
        }
    }
}

/// One arrow of an Attack Flow, between two records by their keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArrowRow {
    /// The step that comes first, or the flow.
    pub before: String,
    pub after: String,
    pub when: When,
}

/// What a source writes about a step of its Attack Flow.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StepDetails {
    pub description: Option<String>,
    pub tactic: Option<String>,
    pub confidence: Option<i64>,
    pub began: Option<DateTime<Utc>>,
    pub ended: Option<DateTime<Utc>>,
}

/// When each bundle was last synced, by name: what an [`Intel`] was read from is unchanged while
/// this is. Each sync stamps its own bundle, and a source is a bundle.
///
/// The latest stamp alone would not do. A sync is stamped when it begins, so of two that overlap
/// the last to commit can have the earlier stamp.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IntelEpoch(BTreeMap<String, Option<String>>);

/// Reads the [`IntelEpoch`]. A database without a schema has no bundles.
pub async fn intel_epoch(graph: &dyn GraphReader) -> Result<IntelEpoch, DetectError> {
    let query = "match $b isa bundle, has bundle-name $n; \
                 fetch { \"name\": $n, \"synced_at\": $b.synced-at };";
    let rows = match read(graph, query, &[], &[]).await {
        Err(DetectError::Epistemic(EpistemicError::SchemaMismatch { .. })) => Vec::new(),
        rows => rows?,
    };
    let stamps = rows
        .iter()
        .map(|row| Ok((field(row, "name")?, opt_str(row, "synced_at"))));
    Ok(IntelEpoch(stamps.collect::<Result<_, DetectError>>()?))
}

/// What every source that a reader may see says.
#[derive(Debug, Default)]
pub struct Intel {
    /// By id.
    pub sources: BTreeMap<String, SourceInfo>,
    /// How many live sources of the database this reader may not see.
    pub withheld: usize,
    /// By id: actors, campaigns, software, techniques, mitigations and vulnerabilities.
    pub things: BTreeMap<String, Thing>,
    /// By source and STIX id.
    pub statements: Vec<StatementRow>,
    /// Every other record, by key.
    others: HashMap<String, RecordRow>,
    /// The keys of each source's records, by the source's id.
    of_source: BTreeMap<String, BTreeSet<String>>,
    /// The thing of each record that has one, and its place among the thing's records.
    thing_of: HashMap<String, (String, usize)>,
    /// What each record names, by key.
    named: BTreeMap<String, BTreeSet<String>>,
    /// The keys of the records that name each thing, by the thing's id, in ascending key order.
    named_by_thing: HashMap<String, Vec<String>>,
    /// The index of each statement in `statements`, by its key.
    statement_idx: HashMap<String, usize>,
}

impl Intel {
    /// What the sources that `access` allows say. A database whose schema has no sources has
    /// none.
    pub async fn read(graph: &dyn GraphReader, access: Access) -> Result<Intel, DetectError> {
        let started = std::time::Instant::now();
        let mut intel = Intel::default();
        let query = "match $s isa intel-source, has concept-id $c; \
                           not { $s has retired-at $gone; }; \
                     fetch { \"id\": $c, \"marking\": $s.tlp, \"imported_at\": $s.timestamp };";
        let sources = match read(graph, query, &[], &[]).await {
            Err(DetectError::Epistemic(EpistemicError::SchemaMismatch { .. })) => return Ok(intel),
            other => other?,
        };
        for row in &sources {
            let marking = marking_of(row);
            if access == Access::Unrestricted && marking.is_some_and(Marking::is_restricted) {
                intel.withheld += 1;
                continue;
            }
            let imported_at = datetime(row, "imported_at")?;
            let source = SourceInfo {
                marking,
                imported_at,
            };
            intel.sources.insert(field(row, "id")?, source);
        }
        if intel.sources.is_empty() {
            return Ok(intel);
        }

        // Every kind is read and the rest is dropped here: a pattern that names the kinds
        // costs several times what the whole read does. Each stage matches only its relation
        // and projects `record-key` in `fetch` so stale statistics cannot produce a key join.
        let records = intel.of_each_source(
            graph,
            "match intel-content (source: $source, record: $r);",
            "\"key\": $r.record-key, \"kind\": $r.stix-kind, \"stix_id\": $r.stix-id, \
             \"attack_id\": $r.attack-id, \"cve_id\": $r.cve-id, \"title\": $r.title, \
             \"names\": [ $r.other-name ]",
        );
        let statements = intel.of_each_source(
            graph,
            "match $x isa intel-statement, \
                   links (stated-by: $source, subject: $a, object: $b);",
            "\"key\": $x.record-key, \"stix_id\": $x.stix-id, \"verb\": $x.stix-verb, \
             \"subject\": $a.record-key, \"object\": $b.record-key",
        );
        let mentions = intel.of_each_source(
            graph,
            "match intel-content (source: $source, record: $a); \
             match intel-mention (naming: $a, named: $b);",
            "\"naming\": $a.record-key, \"named\": $b.record-key",
        );
        // These are most of what a question costs, and none waits for another.
        let (record_rows, statements, mentions) = tokio::try_join!(records, statements, mentions)?;

        let mut records = Vec::new();
        for row in &record_rows {
            let mut other_names = strings(row, "names").map_err(DetectError::Malformed)?;
            other_names.sort();
            let record = RecordRow {
                key: field(row, "key")?,
                source: field(row, "source")?,
                kind: field(row, "kind")?,
                stix_id: opt_str(row, "stix_id"),
                attack_id: opt_str(row, "attack_id"),
                cve_id: opt_str(row, "cve_id"),
                title: opt_str(row, "title"),
                other_names,
                scope: None,
                matched: None,
            };
            let of_source = intel.of_source.entry(record.source.clone()).or_default();
            of_source.insert(record.key.clone());
            if record.is_of_a_thing() {
                records.push(record);
            } else {
                intel.others.insert(record.key.clone(), record);
            }
        }

        // Asked only of a database that holds a flow: one of an earlier version has no scope.
        if intel.others.values().any(|r| r.kind == FLOW) {
            let scopes = intel.of_each_source(
                graph,
                "match intel-content (source: $source, record: $r); \
                 match $r has flow-scope $scope;",
                "\"key\": $r.record-key, \"scope\": $scope",
            );
            for row in &scopes.await? {
                if let Some(flow) = intel.others.get_mut(&field(row, "key")?) {
                    flow.scope = opt_str(row, "scope");
                }
            }
        }

        for row in &statements {
            intel.statements.push(StatementRow {
                key: field(row, "key")?,
                stix_id: field(row, "stix_id")?,
                source: field(row, "source")?,
                verb: field(row, "verb")?,
                subject: field(row, "subject")?,
                object: field(row, "object")?,
            });
        }
        // `statements_of` finds a source's own by this order.
        intel
            .statements
            .sort_by(|a, b| (&a.source, &a.stix_id).cmp(&(&b.source, &b.stix_id)));
        intel.statement_idx = intel
            .statements
            .iter()
            .enumerate()
            .map(|(i, s)| (s.key.clone(), i))
            .collect();

        for row in &mentions {
            let named = intel.named.entry(field(row, "naming")?).or_default();
            named.insert(field(row, "named")?);
        }

        // ATT&CK's sync keeps what else its file held, so a vulnerability could be found there
        // by its STIX id, and would then be another thing than the same CVE of a source.
        let wanted: BTreeMap<String, Record> = records
            .iter()
            .filter(|r| !r.is_vulnerability())
            .map(|r| {
                let record = Record {
                    kind: r.kind.clone(),
                    stix_id: r.stix_id.clone(),
                    attack_id: r.attack_id.clone(),
                    ..Record::default()
                };
                (r.key.clone(), record)
            })
            .collect();
        let mut matches = resolve(graph, &wanted).await?;
        for record in &mut records {
            record.matched = matches
                .remove(&record.key)
                .filter(|m| m.how != How::OtherKind);
        }
        intel.things = group(records);
        for thing in intel.things.values() {
            for (n, record) in thing.records.iter().enumerate() {
                let place = (thing.id.clone(), n);
                intel.thing_of.insert(record.key.clone(), place);
            }
        }
        for (naming_key, named_keys) in &intel.named {
            for named_key in named_keys {
                if let Some((thing_id, _)) = intel.thing_of.get(named_key) {
                    let list = intel.named_by_thing.entry(thing_id.clone()).or_default();
                    if list.last().map(String::as_str) != Some(naming_key.as_str()) {
                        list.push(naming_key.clone());
                    }
                }
            }
        }
        tracing::debug!(
            sources = intel.sources.len(),
            records = record_rows.len(),
            statements = intel.statements.len(),
            mentions = mentions.len(),
            duration_ms = started.elapsed().as_millis() as u64,
            "cyber.intel_read"
        );
        Ok(intel)
    }

    /// The thing that the record `key` belongs to.
    pub fn thing_of(&self, key: &str) -> Option<&Thing> {
        self.things.get(&self.thing_of.get(key)?.0)
    }

    pub fn record(&self, key: &str) -> Option<&RecordRow> {
        match self.thing_of.get(key) {
            Some((thing, n)) => self.things.get(thing)?.records.get(*n),
            None => self.others.get(key),
        }
    }

    /// The id that a reply gives the record `key`: its thing's, or else its own.
    pub fn id_of(&self, key: &str) -> Option<&str> {
        match self.thing_of(key) {
            Some(thing) => Some(&thing.id),
            None => self.record(key).map(RecordRow::id),
        }
    }

    /// The records of `source`, by key.
    pub fn records_of(&self, source: &str) -> impl Iterator<Item = &RecordRow> {
        let keys = self.of_source.get(source).into_iter().flatten();
        keys.filter_map(|key| self.record(key))
    }

    /// The Attack Flow that `source` holds.
    pub fn flow_of(&self, source: &str) -> Option<&RecordRow> {
        self.records_of(source).find(|r| r.kind == FLOW)
    }

    /// The ids of the techniques that the steps of `source`'s flow do.
    pub fn done_in(&self, source: &str) -> BTreeSet<&str> {
        let steps = self.records_of(source).filter(|r| r.is_step());
        let named = steps.filter_map(|step| self.named.get(&step.key)).flatten();
        let things = named.filter_map(|key| self.thing_of(key));
        let techniques = things.filter(|t| t.kind() == ThingKind::Technique);
        techniques.map(|t| t.id.as_str()).collect()
    }

    /// The keys of the records that `key` names, sorted.
    pub fn named_by(&self, key: &str) -> impl Iterator<Item = &str> {
        let named = self.named.get(key).into_iter().flatten();
        named.map(String::as_str)
    }

    /// The arrows of `source`'s flow. Only a source that has one is asked for them: the schema
    /// of an earlier version has none.
    pub async fn arrows(
        &self,
        graph: &dyn GraphReader,
        source: &str,
    ) -> Result<Vec<ArrowRow>, DetectError> {
        let Some(flow) = self.flow_of(source) else {
            return Ok(vec![]);
        };
        // The planner goes by statistics that do not have a load of a moment ago, and would then
        // join all keys with all arrows: the second stage and the late reads leave it no choice.
        let query = "given $s: string; \
                     match $source isa intel-source, has concept-id $id; $id == $s; \
                           intel-content (source: $source, record: $x); $x has record-key $b; \
                     match $n isa intel-next, links (before: $x, after: $y); \
                     fetch { \"before\": $b, \"after\": $y.record-key, \
                             \"when\": $n.next-when };";
        let rows = read_rows(graph, query, &["s"], &[vec![flow.source.as_str()]]).await?;
        rows.iter()
            .map(|row| {
                let when = field(row, "when")?;
                Ok(ArrowRow {
                    before: field(row, "before")?,
                    after: field(row, "after")?,
                    when: When::of(&when).ok_or_else(|| {
                        DetectError::Malformed(format!("an arrow of a flow has the time '{when}'"))
                    })?,
                })
            })
            .collect()
    }

    /// What `source` writes about each step of its flow, by the record's key.
    pub async fn steps(
        &self,
        graph: &dyn GraphReader,
        source: &str,
    ) -> Result<BTreeMap<String, StepDetails>, DetectError> {
        let Some(flow) = self.flow_of(source) else {
            return Ok(BTreeMap::new());
        };
        // Every record is read and the rest is dropped here: a row for each step is slow just
        // after a load, when the planner does not know of it yet.
        let query = "given $s: string; \
                     match $source isa intel-source, has concept-id $id; $id == $s; \
                           intel-content (source: $source, record: $r); \
                     fetch { \"key\": $r.record-key, \"description\": $r.description, \
                             \"tactic\": $r.step-tactic, \"confidence\": $r.step-confidence, \
                             \"began\": $r.step-began, \"ended\": $r.step-ended };";
        let mut steps = BTreeMap::new();
        for row in read_rows(graph, query, &["s"], &[vec![flow.source.as_str()]]).await? {
            let key = field(&row, "key")?;
            if !self.record(&key).is_some_and(RecordRow::is_step) {
                continue;
            }
            let details = StepDetails {
                description: opt_str(&row, "description"),
                tactic: opt_str(&row, "tactic"),
                confidence: row["confidence"].as_i64(),
                began: datetime(&row, "began")?,
                ended: datetime(&row, "ended")?,
            };
            steps.insert(key, details);
        }
        Ok(steps)
    }

    /// Whether `statement` has a step of a flow at an end.
    pub fn is_of_a_step(&self, statement: &StatementRow) -> bool {
        let is_step = |key: &str| self.record(key).is_some_and(RecordRow::is_step);
        is_step(&statement.subject) || is_step(&statement.object)
    }

    /// What `source` states, by STIX id.
    pub fn statements_of(&self, source: &str) -> impl Iterator<Item = &StatementRow> {
        let before = self
            .statements
            .partition_point(|s| s.source.as_str() < source);
        let from_source = &self.statements[before..];
        let count = from_source.partition_point(|s| s.source == source);
        from_source[..count].iter()
    }

    /// The records that name the thing `id`, by key.
    pub fn naming(&self, id: &str) -> Vec<&RecordRow> {
        self.named_by_thing
            .get(id)
            .into_iter()
            .flatten()
            .filter_map(|key| self.record(key))
            .collect()
    }

    /// The ids of the records of `source` that name another of its records, by the id of the
    /// one named: reports, groupings and flows first, then by id. It never names itself, and
    /// the steps of a flow are left out.
    pub fn named_in(&self, source: &str) -> HashMap<&str, Vec<&str>> {
        let mut named_by: HashMap<&str, BTreeSet<(bool, &str)>> = HashMap::new();
        for record in self.records_of(source).filter(|r| !r.is_step()) {
            let Some(id) = self.id_of(&record.key) else {
                continue;
            };
            let named = self.named.get(&record.key).into_iter().flatten();
            for named in named.filter_map(|key| self.id_of(key)) {
                if named != id {
                    let by = named_by.entry(named).or_default();
                    by.insert((!record.is_report(), id));
                }
            }
        }
        let named_by = named_by.into_iter();
        named_by
            .map(|(id, by)| (id, by.into_iter().map(|(_, id)| id).collect()))
            .collect()
    }

    /// Every other thing that a record names together with the thing `id`, by id, with one such
    /// record of each source: a report, grouping or flow before any other, then the first by id.
    pub fn named_with(&self, id: &str) -> BTreeMap<&str, Vec<&RecordRow>> {
        let mut together: BTreeMap<&str, BTreeMap<&str, &RecordRow>> = BTreeMap::new();
        for record in self.naming(id) {
            for key in &self.named[&record.key] {
                let Some((thing, _)) = self.thing_of.get(key).filter(|(t, _)| t != id) else {
                    continue;
                };
                let by_source = together.entry(thing).or_default();
                let best = by_source.entry(&record.source).or_insert(record);
                if (!record.is_report(), record.id()) < (!best.is_report(), best.id()) {
                    *best = record;
                }
            }
        }
        together
            .into_iter()
            .map(|(thing, by)| (thing, by.into_values().collect()))
            .collect()
    }

    /// What the sources write about the statements `keys`, by key.
    pub async fn said(
        &self,
        graph: &dyn GraphReader,
        keys: &BTreeSet<&str>,
    ) -> Result<BTreeMap<String, StatementDetails>, DetectError> {
        let rows: Vec<Vec<&str>> = keys
            .iter()
            .filter_map(|key| self.statement_idx.get(*key).map(|&i| &self.statements[i]))
            .map(|s| vec![&*s.source, &*s.key])
            .collect();
        let query = "given $s: string, $k: string; \
                     match $id isa concept-id; $id == $s; \
                           $xk isa record-key; $xk == $k; \
                     match $source isa intel-source, has $id; \
                           $x isa intel-statement, links (stated-by: $source), has $xk; \
                     fetch { \"key\": $xk, \"text\": $x.statement-text, \
                             \"confidence\": $x.stix-confidence, \"from\": $x.stated-from, \
                             \"until\": $x.stated-until };";
        let mut said = BTreeMap::new();
        for row in self.details(graph, query, &rows).await? {
            let details = StatementDetails {
                text: opt_str(&row, "text"),
                confidence: row["confidence"].as_i64(),
                from: datetime(&row, "from")?,
                until: datetime(&row, "until")?,
            };
            said.insert(field(&row, "key")?, details);
        }
        Ok(said)
    }

    /// What the sources write about the records `keys`, by key.
    pub async fn described(
        &self,
        graph: &dyn GraphReader,
        keys: &BTreeSet<&str>,
    ) -> Result<BTreeMap<String, RecordDetails>, DetectError> {
        let records = keys.iter().filter_map(|key| self.record(key));
        let rows: Vec<Vec<&str>> = records.map(|r| vec![&*r.source, &*r.key]).collect();
        let query = "given $s: string, $k: string; \
                     match $id isa concept-id; $id == $s; \
                           $rk isa record-key; $rk == $k; \
                     match $source isa intel-source, has $id; \
                           $r isa intel-record, has $rk; \
                           intel-content (source: $source, record: $r); \
                     fetch { \"key\": $rk, \"description\": $r.description, \
                             \"author\": $r.report-author, \"published\": $r.published, \
                             \"type\": $r.ioc-type, \"value\": $r.ioc-value, \
                             \"pattern\": $r.stix-pattern, \"until\": $r.valid-until };";
        let mut described = BTreeMap::new();
        for row in self.details(graph, query, &rows).await? {
            let details = RecordDetails {
                description: opt_str(&row, "description"),
                author: opt_str(&row, "author"),
                published: datetime(&row, "published")?,
                value: IndicatorValue::of(&row),
                valid_until: datetime(&row, "until")?,
            };
            described.insert(field(&row, "key")?, details);
        }
        Ok(described)
    }

    /// What each indicator and observable of every source looks for, by the record's key.
    pub async fn values(
        &self,
        graph: &dyn GraphReader,
    ) -> Result<BTreeMap<String, IndicatorValue>, DetectError> {
        // Asking only for the records that have one costs more than reading them all.
        let rows = self.of_each_source(
            graph,
            "match intel-content (source: $source, record: $r);",
            "\"key\": $r.record-key, \"type\": $r.ioc-type, \"value\": $r.ioc-value, \
             \"pattern\": $r.stix-pattern",
        );
        let mut values = BTreeMap::new();
        for row in rows.await? {
            let value = IndicatorValue::of(&row);
            if value != IndicatorValue::default() {
                values.insert(field(&row, "key")?, value);
            }
        }
        Ok(values)
    }

    /// Runs `query` over pairs of a source and a key. Without a pair nothing is run, so a
    /// database whose schema has no sources is not asked for them.
    async fn details(
        &self,
        graph: &dyn GraphReader,
        query: &str,
        rows: &[Vec<&str>],
    ) -> Result<Vec<Value>, DetectError> {
        if rows.is_empty() {
            return Ok(vec![]);
        }
        read_rows(graph, query, &["s", "k"], rows).await
    }

    /// The `fields` of every match of `pattern`, in which `$source` is one of these sources,
    /// and that source's id. Both are this module's own text, never input.
    async fn of_each_source(
        &self,
        graph: &dyn GraphReader,
        pattern: &str,
        fields: &str,
    ) -> Result<Vec<Value>, DetectError> {
        let rows: Vec<Vec<&str>> = self.sources.keys().map(|id| vec![id.as_str()]).collect();
        let query = format!(
            "given $s: string; \
             match $source isa intel-source, has concept-id $id; $id == $s; \
             {pattern} \
             fetch {{ \"source\": $id, {fields} }};"
        );
        read_rows(graph, &query, &["s"], &rows).await
    }
}

/// The things that `records` are, by id. ATT&CK's match of a record comes from its own ids
/// alone, so what it is does not change with another source. The records that match nothing
/// are joined where they share a STIX id, an ATT&CK id and kind, or a CVE id, and never by
/// name.
fn group(records: Vec<RecordRow>) -> BTreeMap<String, Thing> {
    /// The root of `n`'s tree, compressing the path as it goes.
    fn root(parents: &mut [usize], mut n: usize) -> usize {
        let mut r = n;
        while parents[r] != r {
            r = parents[r];
        }
        while parents[n] != r {
            let next = parents[n];
            parents[n] = r;
            n = next;
        }
        r
    }
    #[derive(PartialEq, Eq, Hash)]
    enum Id<'a> {
        Attack(&'a str),
        Stix(&'a str),
        OfKind(&'a str, Option<&'static str>),
        Cve(&'a str),
    }

    let mut parents: Vec<usize> = (0..records.len()).collect();
    let mut sizes: Vec<usize> = vec![1; records.len()];
    let mut first: HashMap<Id, usize> = HashMap::new();
    for (n, record) in records.iter().enumerate() {
        let ids = match record.concept_id() {
            Some(concept_id) => [Some(Id::Attack(concept_id)), None, None],
            None => {
                let attack = record.attack_id.as_deref();
                [
                    record.stix_id.as_deref().map(Id::Stix),
                    attack.map(|id| Id::OfKind(id, id_kind(&record.kind))),
                    record.cve_id.as_deref().map(Id::Cve),
                ]
            }
        };
        for id in ids.into_iter().flatten() {
            let other = *first.entry(id).or_insert(n);
            let (mut a, mut b) = (root(&mut parents, n), root(&mut parents, other));
            if a != b {
                if sizes[a] < sizes[b] {
                    std::mem::swap(&mut a, &mut b);
                }
                parents[b] = a;
                sizes[a] += sizes[b];
            }
        }
    }

    let mut groups: BTreeMap<usize, Vec<RecordRow>> = BTreeMap::new();
    let roots: Vec<usize> = (0..records.len()).map(|n| root(&mut parents, n)).collect();
    for (root, record) in roots.into_iter().zip(records) {
        groups.entry(root).or_default().push(record);
    }
    groups
        .into_values()
        .map(|mut records| {
            records.sort_by(|a, b| (&a.source, &a.key).cmp(&(&b.source, &b.key)));
            let concept_id = records[0].concept_id().map(String::from);
            let least = |id: fn(&RecordRow) -> Option<&str>| records.iter().filter_map(id).min();
            let id = concept_id
                .as_deref()
                .or_else(|| least(|r| r.stix_id.as_deref()))
                .or_else(|| least(|r| Some(&r.key)))
                .unwrap_or_default()
                .to_string();
            let thing = Thing {
                id: id.clone(),
                concept_id,
                records,
            };
            (id, thing)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::super::resolve::How;
    use super::*;

    /// catches: one source's marking that this version does not know failing every question, or
    /// opening that source to agents.
    #[test]
    fn a_marking_that_is_not_known_is_restricted() {
        let marked =
            |marking| marking_of(&serde_json::json!({ "id": "intel/x", "marking": marking }));
        assert_eq!(marked("ultraviolet"), Some(Marking::Unknown));
        assert_eq!(marked("amber+strict"), Some(Marking::AmberStrict));
    }

    /// A record of the source `source` with a STIX id and an ATT&CK id, each empty for none.
    fn record(source: &str, n: usize, kind: &str, stix_id: &str, attack_id: &str) -> RecordRow {
        let some = |id: &str| (!id.is_empty()).then(|| id.to_string());
        RecordRow {
            key: format!("{source}:{n}"),
            source: format!("intel/{source}"),
            kind: kind.into(),
            stix_id: some(stix_id),
            attack_id: some(attack_id),
            cve_id: None,
            title: Some("Axiom".into()),
            other_names: vec![],
            scope: None,
            matched: None,
        }
    }

    /// A vulnerability of the source `source`, all of them with one title.
    fn vulnerability(source: &str, stix_id: &str, cve_id: &str) -> RecordRow {
        RecordRow {
            cve_id: (!cve_id.is_empty()).then(|| cve_id.to_string()),
            ..record(source, 1, "vulnerability", stix_id, "")
        }
    }

    fn is(mut record: RecordRow, concept_id: &str) -> RecordRow {
        record.matched = Some(Match {
            concept_id: concept_id.into(),
            attack_id: Some("G0016".into()),
            retired: false,
            replaced_by: None,
            how: How::AttackId,
        });
        record
    }

    /// The keys of each thing's records, by its id.
    fn grouped(records: Vec<RecordRow>) -> Vec<(String, Vec<String>)> {
        group(records)
            .into_values()
            .map(|t| (t.id, t.records.into_iter().map(|r| r.key).collect()))
            .collect()
    }

    /// catches: two records joined by a name, or by one ATT&CK id across kinds.
    #[test]
    fn records_are_one_thing_only_by_a_shared_id() {
        let cases = [
            (("intrusion-set", "x", ""), ("intrusion-set", "x", ""), 1),
            (("intrusion-set", "x", "G9"), ("threat-actor", "y", "G9"), 1),
            (("malware", "x", "S9"), ("tool", "y", "S9"), 1),
            (
                ("attack-pattern", "x", "T9"),
                ("course-of-action", "y", "T9"),
                2,
            ),
            (("intrusion-set", "", ""), ("intrusion-set", "", ""), 2),
        ];
        for (a, b, things) in cases {
            let records = vec![record("a", 1, a.0, a.1, a.2), record("b", 1, b.0, b.1, b.2)];
            assert_eq!(group(records).len(), things, "{a:?} and {b:?}");
        }
        for (cve_id, things) in [("CVE-2025-49704", 1), ("", 2)] {
            let records = vec![
                vulnerability("a", "x", cve_id),
                vulnerability("b", "y", cve_id),
            ];
            assert_eq!(group(records).len(), things, "{cve_id:?}");
        }
    }

    /// catches: a record that is an ATT&CK object only because another source says so, whose
    /// meaning changes when that source goes.
    #[test]
    fn another_source_does_not_decide_what_a_record_is() {
        let r = is(record("r", 1, "intrusion-set", "x", "G0016"), "stix/g");
        let s = record("s", 1, "intrusion-set", "x", "");
        let things = group(vec![r, s]);
        assert_eq!(things["stix/g"].concept_id.as_deref(), Some("stix/g"));
        assert_eq!(things["x"].concept_id, None);
        assert_eq!(things["x"].records[0].key, "s:1");
    }

    /// catches: a group that is made without the record that joins its two halves.
    #[test]
    fn a_third_record_joins_two() {
        let a = record("a", 1, "malware", "x", "");
        let b = record("b", 1, "malware", "x", "S9");
        let c = record("c", 1, "tool", "w", "S9");
        let all = vec!["a:1".into(), "b:1".into(), "c:1".into()];
        assert_eq!(grouped(vec![a, c, b]), [("w".to_string(), all)]);
    }

    /// catches: an inverted setting, or a class that is neither taken for a person's.
    #[test]
    fn who_may_read_restricted_sources() {
        for (class, setting, access) in [
            (ActorClass::Human, false, Access::All),
            (ActorClass::Human, true, Access::All),
            (ActorClass::Agent, false, Access::Unrestricted),
            (ActorClass::Agent, true, Access::All),
            (ActorClass::Host, false, Access::Unrestricted),
        ] {
            assert_eq!(Access::of(class, setting), access, "{class:?}, {setting}");
        }
    }

    proptest! {
        #![proptest_config(crate::prop::prop_config(256))]

        /// catches: a group, or an id, that depends on the order in which sources were loaded.
        #[test]
        fn a_group_does_not_depend_on_order(
            (records, shuffled) in proptest::collection::vec((0..4usize, 0..4usize, 0..3usize), 0..9)
                .prop_map(|ids| ids.iter().enumerate().map(|(n, (stix, known, kind))| {
                    let id = |prefix: &str, i: &usize| if *i == 0 { String::new() } else { format!("{prefix}{i}") };
                    let source = ["a", "b", "c"][n % 3];
                    match kind {
                        0 => RecordRow {
                            key: format!("{source}:{n}"),
                            ..vulnerability(source, &id("v", stix), &id("CVE-", known))
                        },
                        1 => record(source, n, "tool", &id("x", stix), &id("S", known)),
                        _ => record(source, n, "intrusion-set", &id("x", stix), &id("S", known)),
                    }
                }).collect::<Vec<_>>())
                .prop_flat_map(|records| (Just(records.clone()), Just(records).prop_shuffle()))
        ) {
            let count = records.len();
            let things = group(records);
            prop_assert_eq!(things.values().map(|t| t.records.len()).sum::<usize>(), count);
            prop_assert_eq!(things, group(shuffled));
        }
    }
}
