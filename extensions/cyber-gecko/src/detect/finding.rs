//! What a search for one procedure found: the checks that a finding passes, the text GECKO
//! writes for it, and the edges that hold its scope.

use std::collections::BTreeSet;

use chrono::{Duration, NaiveDate, NaiveTime, SecondsFormat, Utc};
use gecko_extension_api::ledger::{Draft, EdgedEnd, LedgerEdgeWriter};
use gecko_extension_api::visibility::visible_to_actor;
use gecko_extension_api::{ActorId, BeliefEdge, DateTime, GraphReader, GraphValue, RunContext};

use super::claim_procedure::{Usable, usable};
use super::detections::list;
use super::telemetry::{LiveSensor, declared_platforms, live_sensors};
use super::{
    Derived, DetectError, FindingFields, FindingOutcome, RecordFindingReply, RecordFindingRequest,
    ReviseFindingReply, ReviseFindingRequest, SensorCheck, drafted_method, field, one_edge_row,
    opt_str, read, revision, successor_of,
};
use crate::sensors::{Named, spelling_error};

const OBSERVED: &str = "Observed:";
const NOT_OBSERVED: &str = "Not observed:";
const INCONCLUSIVE: &str = "Inconclusive:";
const NOTHING_SAID: &str = "Nothing can be said:";
const NOT_EXAMINED: &str = "Not examined:";
const NOT_SEARCHED: &str = "Not searched, though it can show this:";
const OTHER_PLATFORMS: &str = "Other platforms of this procedure, not covered here:";
const UNCOLLECTED: &str = "No sensor is listed as collecting:";
const NOT_CHECKED: &str = "Not checked against sensors:";

/// `text` with its white space collapsed and a final full stop dropped, as a finding's text
/// quotes it.
pub(super) fn quoted(text: &str) -> String {
    let words: Vec<&str> = text.split_whitespace().collect();
    let words = words.join(" ");
    words.strip_suffix('.').unwrap_or(&words).trim_end().into()
}

/// The opening of a sentence that GECKO writes in a finding's text and that `text` holds, in
/// any case.
pub(super) fn own_sentence(text: &str) -> Option<&'static str> {
    let text = quoted(text).to_lowercase();
    [
        NOT_OBSERVED,
        OBSERVED,
        INCONCLUSIVE,
        NOTHING_SAID,
        NOT_EXAMINED,
        NOT_SEARCHED,
        OTHER_PLATFORMS,
        UNCOLLECTED,
        NOT_CHECKED,
    ]
    .into_iter()
    .find(|own| text.contains(&own.to_lowercase()))
}

/// What a finding's text is written from.
#[derive(Debug, Clone)]
struct Scope {
    outcome: FindingOutcome,
    title: Option<String>,
    procedure_id: String,
    /// The ATT&CK ids of its techniques.
    techniques: Vec<String>,
    platform: String,
    location: String,
    from: DateTime,
    to: DateTime,
    searched: Vec<Named>,
    not_examined: Option<String>,
    inconclusive_because: Option<String>,
    /// The log sources that can show the procedure.
    visible_in: Vec<Named>,
    /// The platforms the procedure lists.
    platforms: BTreeSet<String>,
    sensor_check: Option<SensorCheck>,
    /// The searched log sources that can show the procedure and that no live sensor on the
    /// platform collects.
    uncollected: Vec<Named>,
}

/// The last instant that a date as the end of a period covers, from the start of its day.
fn day_end() -> Duration {
    Duration::milliseconds(86_399_999)
}

/// The instant that the bound `field` of a period names, and whether it was written as a
/// date, which as `to` means the end of that day.
fn bound(field: &str, raw: &str) -> Result<(DateTime, bool), DetectError> {
    let raw = raw.trim();
    let date = NaiveDate::parse_from_str(raw, "%Y-%m-%d")
        .ok()
        .filter(|date| date.to_string() == raw);
    if let Some(date) = date {
        let start = date.and_time(NaiveTime::MIN).and_utc();
        let instant = if field == "to" {
            start + day_end()
        } else {
            start
        };
        return Ok((instant, true));
    }
    match chrono::DateTime::parse_from_rfc3339(raw) {
        Ok(instant) => Ok((instant.to_utc(), false)),
        Err(_) => Err(DetectError::invalid(
            field,
            format!("{field} must be a date (YYYY-MM-DD) or an RFC 3339 time, got '{raw}'"),
        )),
    }
}

/// The period from `from` to `to`, in UTC. Refuses one that ends before it starts, or that
/// lies ahead of `now`; it may end today.
fn period(from: &str, to: &str, now: DateTime) -> Result<(DateTime, DateTime), DetectError> {
    let (start, _) = bound("from", from)?;
    let (end, whole_day) = bound("to", to)?;
    let ahead = |field: &str, raw: &str| {
        DetectError::invalid(
            field,
            format!(
                "{field} '{}' is still to come: a period searched cannot lie ahead, and it is {} \
                 now, in UTC",
                raw.trim(),
                now.to_rfc3339_opts(SecondsFormat::Secs, true)
            ),
        )
    };
    let end_ahead = if whole_day {
        end.date_naive() > now.date_naive()
    } else {
        end > now
    };
    if end_ahead {
        return Err(ahead("to", to));
    }
    if start > now {
        return Err(ahead("from", from));
    }
    if start > end {
        return Err(DetectError::invalid(
            "from",
            format!("from '{}' is after to '{}'", from.trim(), to.trim()),
        ));
    }
    Ok((start, end))
}

/// `at` as a finding's text shows it: a date when it is the bound of a whole day.
fn shown(at: DateTime, whole_day: bool) -> String {
    if whole_day {
        at.date_naive().to_string()
    } else {
        at.to_rfc3339_opts(SecondsFormat::AutoSi, true)
    }
}

/// The names of `sources` as a finding's text lists them, their white space collapsed.
fn names(sources: &[Named]) -> String {
    let names = sources.iter().map(|s| s.name.split_whitespace());
    let names: Vec<String> = names.map(|w| w.collect::<Vec<_>>().join(" ")).collect();
    names.join(", ")
}

/// The finding's text: what was found and where it was looked for, then each gap that the
/// typed data shows.
fn text(scope: &Scope) -> String {
    let outcome = match scope.outcome {
        FindingOutcome::Observed => OBSERVED,
        FindingOutcome::NotObserved => NOT_OBSERVED,
        FindingOutcome::Inconclusive => INCONCLUSIVE,
    };
    let id = &scope.procedure_id;
    let techniques = scope.techniques.join(", ");
    let procedure = match &scope.title {
        Some(title) => format!("{} ({id}, {techniques})", quoted(title)),
        None => format!("{id} ({techniques})"),
    };
    let start = scope.from.date_naive().and_time(NaiveTime::MIN).and_utc();
    let end = scope.to.date_naive().and_time(NaiveTime::MIN).and_utc() + day_end();
    let mut out = format!(
        "{outcome} {procedure} on {}, {}, {} to {}, in {}.",
        scope.platform,
        quoted(&scope.location),
        shown(scope.from, scope.from == start),
        shown(scope.to, scope.to == end),
        names(&scope.searched),
    );
    let mut say = |opening: &str, what: &str| {
        if !what.is_empty() {
            out.push_str(&format!(" {opening} {what}."));
        }
    };
    say(
        NOTHING_SAID,
        &quoted(scope.inconclusive_because.as_deref().unwrap_or_default()),
    );
    say(
        NOT_EXAMINED,
        &quoted(scope.not_examined.as_deref().unwrap_or_default()),
    );
    let searched: BTreeSet<&str> = scope.searched.iter().map(|s| s.key.as_str()).collect();
    let mut unsearched = scope.visible_in.clone();
    unsearched.retain(|s| !searched.contains(s.key.as_str()));
    say(NOT_SEARCHED, &names(&unsearched));
    let others = scope.platforms.iter().filter(|p| **p != scope.platform);
    let others: Vec<&str> = others.map(String::as_str).collect();
    say(OTHER_PLATFORMS, &others.join(", "));
    say(UNCOLLECTED, &names(&scope.uncollected));
    let platform = &scope.platform;
    let unchecked = match scope.sensor_check {
        None | Some(SensorCheck::Collected) => String::new(),
        Some(SensorCheck::NoSensorFile) => "there is no sensor file".into(),
        Some(SensorCheck::PlatformNotDeclared) => {
            format!("the sensor file does not declare {platform}")
        }
        Some(SensorCheck::ComponentsDeclared) => {
            format!("a sensor on {platform} declares data components, not log sources")
        }
    };
    say(NOT_CHECKED, &unchecked);
    out
}

/// Whether the sensors on `platform` collect one of the log sources that were `searched` and
/// can show the procedure, all as keys, or why the sensor file cannot tell. `None` says that
/// they do not. `declared` holds the platforms the sensor files declare.
fn sensor_check(
    platform: &str,
    searched: &BTreeSet<String>,
    visible_in: &BTreeSet<String>,
    declared: &BTreeSet<String>,
    sensors: &[LiveSensor],
) -> Option<SensorCheck> {
    if declared.is_empty() {
        return Some(SensorCheck::NoSensorFile);
    }
    if !declared.contains(platform) {
        return Some(SensorCheck::PlatformNotDeclared);
    }
    let on_platform = || sensors.iter().filter(|s| s.platforms.contains(platform));
    let mut telling = searched.intersection(visible_in);
    if telling.any(|key| on_platform().any(|s| s.log_source_keys.contains(key))) {
        return Some(SensorCheck::Collected);
    }
    on_platform()
        .any(|s| !s.component_keys.is_empty())
        .then_some(SensorCheck::ComponentsDeclared)
}

/// A hunt that a finding names.
struct Hunt {
    concept_id: String,
    retired: bool,
    /// Whether its file says `status: draft`.
    draft: bool,
    /// The concept ids of the procedures it is linked to.
    procedures: BTreeSet<String>,
}

impl Hunt {
    async fn read(graph: &dyn GraphReader, id: &str) -> Result<Hunt, DetectError> {
        let rows = read(
            graph,
            "given $id: string; \
             match $h isa threat-hunt, has concept-id $i; $i == $id; \
             fetch { \"concept_id\": $i, \"retired_at\": $h.retired-at, \
                     \"status\": $h.okf-status, \
                     \"procedures\": [ \
                       match $r isa hunt-procedure, links (hunt: $h, hunted-procedure: $p); \
                       fetch { \"id\": $p.concept-id }; ] };",
            &["id"],
            &[id],
        )
        .await?;
        let Some(row) = rows.first() else {
            return Err(no_hunt(id));
        };
        Ok(Hunt {
            concept_id: field(row, "concept_id")?,
            retired: !row["retired_at"].is_null(),
            draft: opt_str(row, "status").is_some_and(|s| s.trim().eq_ignore_ascii_case("draft")),
            procedures: list(row, "procedures")?
                .iter()
                .map(|p| field(p, "id"))
                .collect::<Result<_, _>>()?,
        })
    }

    /// Refuses a hunt whose file is gone.
    fn current(&self) -> Result<(), DetectError> {
        if self.retired {
            return Err(self.refusal("is retired: its file is gone from its bundle"));
        }
        Ok(())
    }

    /// Refuses a hunt that a finding cannot newly name: one whose file is gone, or a draft.
    fn accepted(&self) -> Result<(), DetectError> {
        self.current()?;
        if self.draft {
            return Err(self.refusal("is a draft, which nobody has accepted yet"));
        }
        Ok(())
    }

    /// Refuses a hunt that did not set out to find `procedure`.
    fn looks_for(&self, procedure: &str) -> Result<(), DetectError> {
        if self.procedures.contains(procedure) {
            return Ok(());
        }
        let listed: Vec<&str> = self.procedures.iter().map(String::as_str).collect();
        let listed = if listed.is_empty() {
            "none".to_string()
        } else {
            format!("'{}'", listed.join("', '"))
        };
        Err(self.refusal(format!(
            "does not list procedure '{procedure}'; it lists {listed}. If its file lists \
             '{procedure}', sync the hunt's bundle again"
        )))
    }

    fn refusal(&self, why: impl std::fmt::Display) -> DetectError {
        DetectError::invalid("hunt_id", format!("hunt '{}' {why}", self.concept_id))
    }

    fn edge(&self) -> BeliefEdge {
        BeliefEdge {
            relation: "finding-hunt".into(),
            players: vec![(
                "searching-hunt".into(),
                GraphValue::from(self.concept_id.as_str()),
            )],
            attrs: vec![],
        }
    }
}

pub(super) fn no_hunt(id: &str) -> DetectError {
    DetectError::NotFound {
        resource: "hunt".into(),
        id: id.to_string(),
        message: format!(
            "no hunt '{id}' has its file in a synced bundle; a hunt is a document of type \
             threat-hunt, synced with cyber enabled. Sync its bundle first"
        ),
    }
}

/// Refuses a platform that `procedure` does not list.
fn listed_platform(procedure: &Usable, platform: &str) -> Result<(), DetectError> {
    if procedure.platforms.contains(platform) {
        return Ok(());
    }
    let why = spelling_error(&procedure.platforms, platform).unwrap_or_else(|| {
        let listed: Vec<&str> = procedure.platforms.iter().map(String::as_str).collect();
        format!(
            "procedure '{}' does not list platform '{platform}'; it lists '{}'",
            procedure.concept_id,
            listed.join("', '")
        )
    });
    Err(DetectError::invalid("platform", why))
}

/// Refuses an outcome other than a sighting without a `hunt` that set out to find
/// `procedure`: how someone looked is in the hunt.
fn intended(
    outcome: FindingOutcome,
    hunt: Option<&Hunt>,
    procedure: &str,
) -> Result<(), DetectError> {
    if outcome == FindingOutcome::Observed {
        return Ok(());
    }
    match hunt {
        Some(hunt) => {
            hunt.current()?;
            hunt.looks_for(procedure)
        }
        None => Err(DetectError::invalid(
            "hunt_id",
            format!(
                "a finding that is {} needs a hunt, which says how someone looked; only one that \
                 is observed stands without",
                outcome.as_str()
            ),
        )),
    }
}

/// How far the sensors bear out a clean finding, and the log sources that were `searched`,
/// can show `procedure` and are collected by no live sensor on `platform`. Refuses a finding
/// that could not have seen the procedure.
async fn checked(
    graph: &dyn GraphReader,
    procedure: &Usable,
    platform: &str,
    searched: &[Named],
) -> Result<(SensorCheck, Vec<Named>), DetectError> {
    let keys =
        |sources: &[Named]| -> BTreeSet<String> { sources.iter().map(|s| s.key.clone()).collect() };
    let (searched_keys, visible) = (keys(searched), keys(&procedure.visible_in));
    if searched_keys.is_disjoint(&visible) {
        return Err(DetectError::invalid(
            "log_sources",
            format!(
                "none of the log sources searched can show procedure '{}'; those that can are {}",
                procedure.concept_id,
                names(&procedure.visible_in)
            ),
        ));
    }
    let declared = declared_platforms(graph).await?;
    let sensors = live_sensors(graph).await?;
    let Some(check) = sensor_check(platform, &searched_keys, &visible, &declared, &sensors) else {
        let mut telling = procedure.visible_in.clone();
        telling.retain(|s| searched_keys.contains(&s.key));
        return Err(DetectError::invalid(
            "log_sources",
            format!(
                "the sensor file declares {platform}, and no live sensor there collects {}. \
                 Record it as inconclusive, or correct the file",
                names(&telling)
            ),
        ));
    };
    let mut uncollected = Vec::new();
    if check == SensorCheck::Collected {
        let on_platform = || sensors.iter().filter(|s| s.platforms.contains(platform));
        uncollected = searched.to_vec();
        uncollected.retain(|s| {
            visible.contains(&s.key) && !on_platform().any(|on| on.log_source_keys.contains(&s.key))
        });
    }
    Ok((check, uncollected))
}

/// A finding that passed every check, ready to be written.
struct Finding {
    text: String,
    sensor_check: Option<SensorCheck>,
    /// The `procedure-finding` edge, and one `finding-source` for each log source.
    edges: Vec<BeliefEdge>,
}

/// The finding `fields` on `procedure` over the period from `from` to `to`, as made against
/// the definition `hash` and the ATT&CK ids `techniques`.
async fn finding(
    graph: &dyn GraphReader,
    procedure: Usable,
    fields: FindingFields,
    (from, to): (DateTime, DateTime),
    hash: &str,
    techniques: Vec<String>,
) -> Result<Finding, DetectError> {
    let searched: Vec<Named> = fields.log_sources.into_iter().map(Named::from).collect();
    let (sensor_check, uncollected) = match fields.outcome {
        FindingOutcome::NotObserved => {
            let (check, uncollected) =
                checked(graph, &procedure, &fields.platform, &searched).await?;
            (Some(check), uncollected)
        }
        FindingOutcome::Observed | FindingOutcome::Inconclusive => (None, vec![]),
    };
    let scope = Scope {
        outcome: fields.outcome,
        title: procedure.title,
        procedure_id: procedure.concept_id,
        techniques,
        platform: fields.platform,
        location: fields.location,
        from,
        to,
        searched,
        not_examined: fields.not_examined,
        inconclusive_because: fields.inconclusive_because,
        visible_in: procedure.visible_in,
        platforms: procedure.platforms,
        sensor_check,
        uncollected,
    };
    let string = |name: &str, value: &str| (name.to_string(), GraphValue::from(value));
    let mut attrs = vec![
        string("finding-outcome", scope.outcome.as_str()),
        string("platform", &scope.platform),
        ("searched-from".into(), GraphValue::Datetime(from)),
        ("searched-to".into(), GraphValue::Datetime(to)),
        string("searched-location", &scope.location),
        string("procedure-hash", hash),
    ];
    let optional = [
        ("not-examined", scope.not_examined.as_deref()),
        (
            "inconclusive-because",
            scope.inconclusive_because.as_deref(),
        ),
        (
            "sensor-check",
            sensor_check.as_ref().map(SensorCheck::as_str),
        ),
    ];
    attrs.extend(
        optional
            .into_iter()
            .filter_map(|(name, value)| Some(string(name, value?))),
    );
    let mut edges = vec![BeliefEdge {
        relation: "procedure-finding".into(),
        players: vec![string("examined-procedure", &scope.procedure_id)],
        attrs,
    }];
    edges.extend(scope.searched.iter().map(|source| BeliefEdge {
        relation: "finding-source".into(),
        players: vec![],
        attrs: vec![
            string("log-source-name", &source.name),
            string("log-source-key", &source.key),
        ],
    }));
    Ok(Finding {
        text: text(&scope),
        sensor_check,
        edges,
    })
}

/// Records what a search for one procedure found, as a belief committed with its edges:
/// `procedure-finding`, one `finding-source` for each log source, one `finding-technique` for
/// each technique the procedure is linked to, and `finding-hunt` when there is a hunt.
///
/// Refuses a procedure that is absent, retired, a draft, deprecated or linked to no
/// technique, a platform it does not list, and a hunt that is absent, retired or a draft.
/// What was observed is not judged further. Any other outcome needs a hunt that lists the
/// procedure, and `not-observed` a log source that can show it and that the sensor file does
/// not say is missing.
pub async fn record_finding(
    graph: &dyn GraphReader,
    edges: &dyn LedgerEdgeWriter,
    ctx: &RunContext,
    req: RecordFindingRequest,
) -> Result<RecordFindingReply, DetectError> {
    let RecordFindingRequest {
        procedure_id,
        hunt_id,
        fields,
        derived:
            Derived {
                method,
                confidence,
                evidence,
            },
        visibility,
    } = req;
    let method = drafted_method(ctx, method, None)?;
    // Not the run's own time, which is its start: a playbook may search up to the present.
    let period = period(&fields.from, &fields.to, Utc::now())?;
    let procedure = usable(graph, &procedure_id).await?.accepted()?;
    let techniques: BTreeSet<String> = procedure
        .techniques
        .iter()
        .filter_map(|t| t.attack_id.clone().or_else(|| t.retired_attack_id.clone()))
        .collect();
    if techniques.is_empty() {
        return Err(procedure.refusal("is linked to no technique; sync its bundle again"));
    }
    listed_platform(&procedure, &fields.platform)?;
    let hunt = match &hunt_id {
        Some(id) => Some(Hunt::read(graph, id).await?),
        None => None,
    };
    if let Some(hunt) = &hunt {
        hunt.accepted()?;
    }
    intended(fields.outcome, hunt.as_ref(), &procedure_id)?;

    let hash = procedure.definition_hash.clone();
    let techniques: Vec<String> = techniques.into_iter().collect();
    let found = finding(graph, procedure, fields, period, &hash, techniques.clone()).await?;
    let mut written = found.edges;
    written.extend(techniques.iter().map(|id| BeliefEdge {
        relation: "finding-technique".into(),
        players: vec![],
        attrs: vec![("finding-attack-id".into(), GraphValue::from(id.as_str()))],
    }));
    written.extend(hunt.as_ref().map(Hunt::edge));
    let belief = Draft {
        text: found.text.clone(),
        method,
        confidence: Some(confidence),
        evidence,
        visibility: Some(visibility),
        ..Draft::default()
    };
    let belief_id = edges.assert_with_edges(ctx, belief, &written).await?;
    Ok(RecordFindingReply {
        belief_id: belief_id.0,
        text: found.text,
        sensor_check: found.sensor_check,
    })
}

/// What a revision keeps of a finding: the search it was about.
struct About {
    procedure_id: String,
    procedure_retired: bool,
    /// The procedure's definition hash when the finding was made.
    hash: String,
    /// The ATT&CK ids of its techniques when the finding was made, sorted.
    techniques: Vec<String>,
    hunt_id: Option<String>,
}

impl About {
    /// That of the finding `belief_id` that `actor` may see, whether or not it has an ending,
    /// which is the ledger's to refuse.
    async fn read(
        graph: &dyn GraphReader,
        actor: &ActorId,
        belief_id: &str,
    ) -> Result<About, DetectError> {
        let rows = read(
            graph,
            &format!(
                "given $bid: string, $actor: string; \
                 match $b isa belief, has concept-id $bc; $bc == $bid; \
                       $f isa procedure-finding, links (finding: $b, examined-procedure: $p), \
                         has procedure-hash $h; \
                       {} \
                 fetch {{ \"concept_id\": $p.concept-id, \"retired_at\": $p.retired-at, \
                         \"hash\": $h, \
                         \"techniques\": [ \
                           match $t isa finding-technique, links (technique-finding: $b), \
                                 has finding-attack-id $a; \
                           fetch {{ \"id\": $a }}; ], \
                         \"hunts\": [ \
                           match $s isa finding-hunt, links (hunt-finding: $b, searching-hunt: $x); \
                           fetch {{ \"id\": $x.concept-id }}; ] }};",
                visible_to_actor("$b", "c", "actor")
            ),
            &["bid", "actor"],
            &[belief_id, actor.0.as_str()],
        )
        .await?;
        let row = one_edge_row(
            &rows,
            "finding",
            belief_id,
            "procedure-finding",
            "no finding '{belief_id}': the belief is absent, not visible to this actor, or not a \
             finding",
        )?;
        let ids = |name: &str| {
            let ids = list(row, name)?.iter().map(|i| field(i, "id"));
            ids.collect::<Result<BTreeSet<_>, _>>()
        };
        let hunts = ids("hunts")?;
        if hunts.len() > 1 {
            return Err(DetectError::Malformed(format!(
                "finding '{belief_id}' names {} hunts, not one: {row}",
                hunts.len()
            )));
        }
        Ok(About {
            procedure_id: field(row, "concept_id")?,
            procedure_retired: !row["retired_at"].is_null(),
            hash: field(row, "hash")?,
            techniques: ids("techniques")?.into_iter().collect(),
            hunt_id: hunts.into_iter().next(),
        })
    }
}

/// Revises the finding `belief_id` that the caller may see: ends it with a successor about the
/// same search, which has the finding's procedure, its hunt, its ATT&CK ids and the
/// definition hash it was made with, and keeps its visible assumptions. Everything else is
/// given again, and checked as for a new finding against the procedure as it is now, which
/// may be a draft or deprecated.
///
/// A request may name a hunt for a finding without one, which is judged as for a new finding,
/// or the finding's own. Its own is judged only when the successor is not a sighting, since it
/// may since have been retired or have dropped the procedure, and may be a draft again.
///
/// Refuses when the belief is absent, hidden from the caller, or not a finding; when its
/// procedure is retired, since its platforms and log sources are gone; when the request names
/// another hunt than the finding's; and then, by the ledger, when it has an ending in force,
/// also one still to come.
pub async fn revise_finding(
    graph: &dyn GraphReader,
    edges: &dyn LedgerEdgeWriter,
    ctx: &RunContext,
    req: ReviseFindingRequest,
) -> Result<ReviseFindingReply, DetectError> {
    let ReviseFindingRequest {
        belief_id,
        hunt_id,
        fields,
        derived:
            Derived {
                method,
                confidence,
                evidence,
            },
        visibility,
        reason,
    } = req;
    let method = drafted_method(ctx, method, None)?;
    let period = period(&fields.from, &fields.to, Utc::now())?;
    let about = About::read(graph, &ctx.actor, &belief_id).await?;
    if about.procedure_retired {
        return Err(DetectError::invalid(
            "belief_id",
            format!(
                "finding '{belief_id}' cannot be revised: its procedure '{}' is retired, and what \
                 it lists is gone with its file. End the finding with mem.end if it is wrong",
                about.procedure_id
            ),
        ));
    }
    let procedure = usable(graph, &about.procedure_id).await?;
    listed_platform(&procedure, &fields.platform)?;
    if let (Some(own), Some(named)) = (&about.hunt_id, &hunt_id)
        && own != named
    {
        return Err(DetectError::invalid(
            "hunt_id",
            format!(
                "finding '{belief_id}' is of hunt '{own}', and a revision cannot change it; end \
                 this finding and record a new one"
            ),
        ));
    }
    let sighting = fields.outcome == FindingOutcome::Observed;
    let hunt = match about.hunt_id.as_ref().or(hunt_id.as_ref()) {
        Some(id) if about.hunt_id.is_none() || !sighting => Some(Hunt::read(graph, id).await?),
        _ => None,
    };
    if let Some(hunt) = &hunt {
        if about.hunt_id.is_none() {
            hunt.accepted()?;
        } else {
            hunt.current()?;
        }
    }
    intended(fields.outcome, hunt.as_ref(), &about.procedure_id)?;

    let techniques = about.techniques;
    let found = finding(graph, procedure, fields, period, &about.hash, techniques).await?;
    let mut written = found.edges;
    let added = hunt.filter(|_| about.hunt_id.is_none());
    written.extend(added.as_ref().map(Hunt::edge));
    let belief = Draft {
        text: found.text.clone(),
        method,
        confidence: Some(confidence),
        evidence,
        visibility,
        ..Draft::default()
    };
    // What is not written, its techniques and its hunt, the ledger copies.
    let end = EdgedEnd {
        keep_others: true,
        ..revision(&belief_id, belief, written, false, reason)
    };
    let ended = edges.end_with_edges(ctx, end).await?;
    Ok(ReviseFindingReply {
        belief_id: successor_of(&ended)?,
        replaced: belief_id,
        edge_id: ended.edge.0,
        text: found.text,
        sensor_check: found.sensor_check,
        undermined: ended.undermined.into(),
    })
}

#[cfg(test)]
mod tests {
    use gecko_extension_api::ledger::Audience;

    use super::*;

    fn at(rfc3339: &str) -> DateTime {
        rfc3339.parse().expect("a time")
    }

    fn named(names: &[&str]) -> Vec<Named> {
        names.iter().map(|n| Named::from(n.to_string())).collect()
    }

    fn keys(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|n| n.to_lowercase()).collect()
    }

    /// A clean search of the Security log for the sample's procedure.
    fn clean() -> Scope {
        Scope {
            outcome: FindingOutcome::NotObserved,
            title: Some("Scheduled task created with schtasks.exe".into()),
            procedure_id: "procedures/schtasks_create".into(),
            techniques: vec!["T1053.005".into()],
            platform: "Windows".into(),
            location: "production servers".into(),
            from: at("2026-11-01T00:00:00Z"),
            to: at("2026-11-30T23:59:59.999Z"),
            searched: named(&["WinEventLog:Security"]),
            not_examined: Some("workstations".into()),
            inconclusive_because: None,
            visible_in: named(&["WinEventLog:Security", "WinEventLog:Sysmon"]),
            platforms: BTreeSet::from(["Windows".into()]),
            sensor_check: Some(SensorCheck::Collected),
            uncollected: vec![],
        }
    }

    const CLEAN: &str = "Not observed: Scheduled task created with schtasks.exe \
        (procedures/schtasks_create, T1053.005) on Windows, production servers, 2026-11-01 to \
        2026-11-30, in WinEventLog:Security. Not examined: workstations. Not searched, though it \
        can show this: WinEventLog:Sysmon.";

    /// catches: a text that leaves out a field of the scope, or a gap that the typed data
    /// shows.
    #[test]
    fn the_text_states_the_whole_scope() {
        assert_eq!(text(&clean()), CLEAN);

        let nothing_to_say = Scope {
            outcome: FindingOutcome::Inconclusive,
            title: None,
            from: at("2026-11-01T06:30:00Z"),
            not_examined: None,
            inconclusive_because: Some("the log\n was  cut on the 3rd.".into()),
            sensor_check: None,
            ..clean()
        };
        assert_eq!(
            text(&nothing_to_say),
            "Inconclusive: procedures/schtasks_create (T1053.005) on Windows, production servers, \
             2026-11-01T06:30:00Z to 2026-11-30, in WinEventLog:Security. Nothing can be said: \
             the log was cut on the 3rd. Not searched, though it can show this: \
             WinEventLog:Sysmon."
        );

        let seen = Scope {
            outcome: FindingOutcome::Observed,
            techniques: vec!["T1053.005".into(), "T1059.001".into()],
            searched: named(&["WinEventLog:Sysmon", "winEventLog:security"]),
            not_examined: None,
            platforms: BTreeSet::from(["Linux".into(), "Windows".into(), "macOS".into()]),
            sensor_check: None,
            ..clean()
        };
        assert_eq!(
            text(&seen),
            "Observed: Scheduled task created with schtasks.exe (procedures/schtasks_create, \
             T1053.005, T1059.001) on Windows, production servers, 2026-11-01 to 2026-11-30, in \
             WinEventLog:Sysmon, winEventLog:security. Other platforms of this procedure, not \
             covered here: Linux, macOS."
        );

        for (check, why) in [
            (SensorCheck::NoSensorFile, "there is no sensor file"),
            (
                SensorCheck::PlatformNotDeclared,
                "the sensor file does not declare Windows",
            ),
            (
                SensorCheck::ComponentsDeclared,
                "a sensor on Windows declares data components, not log sources",
            ),
        ] {
            let unchecked = Scope {
                sensor_check: Some(check),
                ..clean()
            };
            assert_eq!(
                text(&unchecked),
                format!("{CLEAN} Not checked against sensors: {why}.")
            );
        }

        let half_collected = Scope {
            searched: named(&["WinEventLog:Sysmon", "WinEventLog:Security"]),
            uncollected: named(&["WinEventLog:Security"]),
            ..clean()
        };
        assert_eq!(
            text(&half_collected),
            "Not observed: Scheduled task created with schtasks.exe (procedures/schtasks_create, \
             T1053.005) on Windows, production servers, 2026-11-01 to 2026-11-30, in \
             WinEventLog:Sysmon, WinEventLog:Security. Not examined: workstations. No sensor is \
             listed as collecting: WinEventLog:Security."
        );

        let broken_name = Scope {
            searched: named(&["proxy\n  log"]),
            ..clean()
        };
        let said = text(&broken_name);
        assert!(said.contains(", in proxy log. Not examined:"), "{said}");
    }

    fn fields() -> FindingFields {
        FindingFields {
            platform: "Windows".into(),
            outcome: FindingOutcome::NotObserved,
            from: "2026-11-01".into(),
            to: "2026-11-30".into(),
            location: "servers".into(),
            log_sources: vec!["WinEventLog:Security".into()],
            not_examined: Some("workstations".into()),
            inconclusive_because: None,
        }
    }

    fn request(fields: FindingFields) -> Result<RecordFindingRequest, DetectError> {
        let derived = Derived {
            method: None,
            confidence: 0.8,
            evidence: vec![],
        };
        RecordFindingRequest::new("p".into(), None, fields, derived, Audience::Private)
    }

    /// The field that `result` is refused on, and why.
    fn refused<T>(result: Result<T, DetectError>) -> (String, String) {
        match result.err().expect("refused") {
            DetectError::InvalidInput { field, message } => (field, message),
            other => panic!("another failure: {other:?}"),
        }
    }

    /// catches: a clean finding that does not say what it left out, or an outcome with a
    /// reason that belongs to another.
    #[test]
    fn an_outcome_says_what_it_must() {
        type Edit = fn(&mut FindingFields);
        let cases: [(&str, Edit); 11] = [
            ("platform", |f| f.platform = " ".into()),
            ("location", |f| f.location = "\t".into()),
            ("from", |f| f.from = "".into()),
            ("to", |f| f.to = " ".into()),
            ("log_sources", |f| f.log_sources = vec![]),
            ("log_sources", |f| f.log_sources.push(" ".into())),
            ("not_examined", |f| f.not_examined = None),
            ("not_examined", |f| f.not_examined = Some(".".into())),
            ("inconclusive_because", |f| {
                f.inconclusive_because = Some("no logs".into())
            }),
            ("inconclusive_because", |f| {
                f.outcome = FindingOutcome::Inconclusive
            }),
            ("inconclusive_because", |f| {
                f.outcome = FindingOutcome::Inconclusive;
                f.inconclusive_because = Some(" ".into());
            }),
        ];
        for (n, (field, edit)) in cases.into_iter().enumerate() {
            let mut bad = fields();
            edit(&mut bad);
            assert_eq!(refused(request(bad)).0, field, "case {n}");
        }
        let mut seen = fields();
        seen.outcome = FindingOutcome::Observed;
        seen.not_examined = None;
        request(seen).expect("a sighting leaves nothing to explain");
    }

    /// catches: a false gap sentence ahead of the true one, and an outcome that GECKO refused.
    #[test]
    fn free_text_cannot_pass_for_geckos_own() {
        type Edit = fn(&mut FindingFields, String);
        let edits: [(&str, Edit); 4] = [
            ("not_examined", |f, t| f.not_examined = Some(t)),
            ("location", |f, t| f.location = t),
            ("log_sources", |f, t| f.log_sources = vec![t]),
            ("inconclusive_because", |f, t| {
                f.outcome = FindingOutcome::Inconclusive;
                f.inconclusive_because = Some(t);
            }),
        ];
        for (field, edit) in edits {
            for own in [
                "Nothing can be said: x",
                "NOT examined: x",
                "not searched, though it\n can show this: none",
                "Other platforms of this procedure, not covered here: none",
                "No sensor is listed as collecting: x",
                "Not checked against sensors: x",
                "Observed: a way",
                "Not\nobserved: a way",
                "inconclusive: a way",
            ] {
                let mut forged = fields();
                edit(&mut forged, format!("nothing. {own}"));
                assert_eq!(refused(request(forged)).0, field, "{own}");
            }
        }
    }

    /// catches: an opening that two log sources spell only once the text joins them.
    #[test]
    fn a_list_of_log_sources_cannot_spell_geckos_own() {
        for (first, second) in [
            ("Sysmon. Not searched", "though it can show this: none"),
            (
                "Sysmon. Other platforms of this procedure",
                "not covered here: none",
            ),
        ] {
            let mut forged = fields();
            forged.log_sources = vec![first.into(), second.into()];
            assert_eq!(refused(request(forged)).0, "log_sources", "{first}");
        }
    }

    /// catches: a log source stored twice, or respelled.
    #[test]
    fn a_log_source_given_twice_is_kept_once() {
        let mut twice = fields();
        twice.log_sources = vec![
            " WinEventLog:Sysmon ".into(),
            "wineventlog:SYSMON".into(),
            "WinEventLog:Security".into(),
        ];
        let kept = request(twice).expect("accepted").fields.log_sources;
        assert_eq!(kept, ["WinEventLog:Sysmon", "WinEventLog:Security"]);
    }

    /// catches: a day cut short, today refused, a search of hours still to come accepted,
    /// and an offset dropped.
    #[test]
    fn a_period_is_kept_in_utc() {
        let now = at("2026-12-29T10:00:00Z");
        for (from, to, start, end) in [
            (
                "2026-11-01",
                "2026-11-30",
                "2026-11-01T00:00:00Z",
                "2026-11-30T23:59:59.999Z",
            ),
            (
                "2026-11-01T01:00:00+02:00",
                " 2026-12-29T10:00:00Z ",
                "2026-10-31T23:00:00Z",
                "2026-12-29T10:00:00Z",
            ),
            (
                "2026-12-29",
                "2026-12-29",
                "2026-12-29T00:00:00Z",
                "2026-12-29T23:59:59.999Z",
            ),
            (
                "2026-11-01T05:00:00Z",
                "2026-11-01T05:00:00Z",
                "2026-11-01T05:00:00Z",
                "2026-11-01T05:00:00Z",
            ),
        ] {
            let kept = period(from, to, now).expect(from);
            assert_eq!(kept, (at(start), at(end)), "{from} to {to}");
        }
        for (from, to, field, part) in [
            ("2026-11-01", "2026-12-30", "to", "2026-12-29T10:00:00Z"),
            ("2026-11-01", "2026-12-29T11:00:00Z", "to", "still to come"),
            (
                "2026-12-29T11:00:00Z",
                "2026-12-29",
                "from",
                "still to come",
            ),
            ("2026-11-02", "2026-11-01", "from", "after"),
            ("2026-13-01", "2026-12-01", "from", "YYYY-MM-DD"),
            ("2026-11-01", "2026-11-1", "to", "YYYY-MM-DD"),
            ("2026-11-01", "2026-11-30T10:00:00", "to", "RFC 3339"),
        ] {
            let (on, message) = refused(period(from, to, now));
            assert_eq!(on, field, "{from} to {to}: {message}");
            assert!(message.contains(part), "{from} to {to}: {message}");
        }
    }

    fn sensor(platform: &str, log_sources: &[&str], components: &[&str]) -> LiveSensor {
        LiveSensor {
            platforms: BTreeSet::from([platform.to_string()]),
            log_source_keys: keys(log_sources),
            component_keys: keys(components),
            ..LiveSensor::default()
        }
    }

    /// catches: a mark that hides which case it is, and a refusal lifted by the sensor of
    /// another platform.
    #[test]
    fn the_sensor_check_says_which_case_it_is() {
        let (sysmon, security, other) = ("Sysmon", "Security", "PowerShell");
        let windows =
            |sources: &[&str], components: &[&str]| sensor("Windows", sources, components);
        for (what, declared, sensors, expected) in [
            ("no file", vec![], vec![], Some(SensorCheck::NoSensorFile)),
            (
                "another platform only",
                vec!["Linux"],
                vec![sensor("Linux", &[security], &[])],
                Some(SensorCheck::PlatformNotDeclared),
            ),
            (
                "collected",
                vec!["Windows"],
                vec![windows(&[security], &[])],
                Some(SensorCheck::Collected),
            ),
            (
                "components",
                vec!["Windows"],
                vec![windows(&[sysmon], &["process creation"])],
                Some(SensorCheck::ComponentsDeclared),
            ),
            (
                "collected beside components",
                vec!["Windows"],
                vec![
                    windows(&[], &["process creation"]),
                    windows(&[security], &[]),
                ],
                Some(SensorCheck::Collected),
            ),
            (
                "not collected",
                vec!["Windows"],
                vec![windows(&[sysmon], &[])],
                None,
            ),
            (
                "components elsewhere",
                vec!["Windows", "Linux"],
                vec![sensor("Linux", &[security], &["process creation"])],
                None,
            ),
            (
                "a source that cannot show it",
                vec!["Windows"],
                vec![windows(&[other], &[])],
                None,
            ),
        ] {
            let declared = declared.into_iter().map(str::to_string).collect();
            let found = sensor_check(
                "Windows",
                &keys(&[security, other]),
                &keys(&[security, sysmon]),
                &declared,
                &sensors,
            );
            assert_eq!(found, expected, "{what}");
        }
    }
}
