//! The ATT&CK coverage matrix: every live tactic as a column in the stored matrix
//! order, every live technique and sub-technique as a cell listed once, and each
//! cell's status from the visible claims holding at a bitemporal point.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use std::cmp::Ordering;

use gecko_extension_api::visibility::visible_to_actor;
use gecko_extension_api::{ActorId, BitemporalPoint, Entrenchment, GraphReader, GraphValue};
use serde_json::Value;

use super::overlay;
use super::telemetry::{self, PlatformStatus, strings};
use super::{
    CellStatus, ClaimCell, DetectError, Matrix, MatrixBasis, MatrixCell, MatrixRow, MatrixTactic,
    MatrixTotals, Pair, PlatformCell, ReferenceBasis, RetiredClaim, StatusCounts, field, live,
    opt_str, read,
};

/// What a matrix read asks for beyond the point.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MatrixRequest {
    /// Narrows the cells and the evaluation to one platform.
    pub platform: Option<String>,
    /// The adversary whose techniques are marked, by STIX id or ATT&CK id.
    pub overlay: Option<String>,
}

/// The note when no monitored environment declares a platform.
pub(super) const NO_SENSOR_FILE: &str = "no sensor file is synced, so no platform is declared and every claimed technique is unassessed";
/// The note when no live technique is stored.
const NO_ATTACK: &str = "no ATT&CK techniques are synced; sync a STIX bundle to fill the matrix";

/// The ATT&CK matrix at `point`, from the claims `actor` may see: every live
/// technique a cell, each claimed one judged on the evaluation platforms (the
/// declared platforms, narrowed to `req.platform`) against the current sensors.
pub async fn matrix(
    graph: &dyn GraphReader,
    actor: &ActorId,
    point: &BitemporalPoint,
    req: &MatrixRequest,
) -> Result<Matrix, DetectError> {
    let platform = req.platform.as_deref();
    if let Some(p) = platform
        && (p.trim().is_empty() || p.trim() != p)
    {
        return Err(DetectError::InvalidInput {
            field: "platform".into(),
            message: format!("platform '{p}' is blank or has surrounding whitespace"),
        });
    }
    let mut skeleton = skeleton(graph, platform).await?;
    let declared = telemetry::declared_platforms(graph).await?;
    let mut notes = Vec::new();
    if let Some(p) = platform {
        check_platform(p, &declared, &skeleton.attack_platforms)?;
        if !declared.is_empty() && !declared.contains(p) {
            notes.push(format!(
                "no sensor file declares platform '{p}', so claimed techniques on it are unassessed"
            ));
        }
    }
    let target = match req.overlay.as_deref() {
        Some(id) => Some(overlay::resolve_overlay(graph, id).await?),
        None => None,
    };
    let claims = point_claims(graph, actor, point).await?;
    let evaluation: Vec<String> = declared
        .iter()
        .filter(|p| platform.is_none_or(|q| q == p.as_str()))
        .cloned()
        .collect();

    // Claims on live cells, by cell; claims on techniques that are not live.
    let mut by_cell: BTreeMap<String, BTreeMap<String, ClaimCell>> = BTreeMap::new();
    let mut retired_claims = BTreeMap::new();
    for c in claims {
        if !c.live {
            retired_claims.insert(
                c.cell.belief_id.clone(),
                RetiredClaim {
                    belief_id: c.cell.belief_id,
                    logic_id: c.cell.logic_id,
                    technique_concept_id: c.technique,
                    retired_attack_id: c.retired_attack_id,
                },
            );
        } else if skeleton.cells.contains_key(&c.technique) {
            by_cell
                .entry(c.technique)
                .or_default()
                .insert(c.cell.belief_id.clone(), c.cell);
        }
    }

    let pairs: BTreeSet<Pair> = by_cell
        .keys()
        .flat_map(|t| evaluation.iter().map(move |p| (t.clone(), p.clone())))
        .collect();
    let verdicts = telemetry::telemetry(graph, &pairs).await?;

    for (technique, claims) in by_cell {
        let Some(cell) = skeleton.cells.get_mut(&technique) else {
            continue;
        };
        let mut claims: Vec<ClaimCell> = claims.into_values().collect();
        claims.sort_by(claim_order);
        let statuses: Vec<PlatformStatus> = evaluation
            .iter()
            .map(|p| {
                verdicts
                    .get(&(technique.clone(), p.clone()))
                    .map_or(PlatformStatus::Unassessed, |v| v.status)
            })
            .collect();
        cell.platforms = evaluation
            .iter()
            .zip(&statuses)
            .map(|(p, s)| PlatformCell {
                platform: p.clone(),
                status: cell_status(*s),
            })
            .collect();
        cell.status = roll_up(statuses);
        cell.rule_count = claims
            .iter()
            .map(|c| c.logic_id.as_str())
            .collect::<BTreeSet<_>>()
            .len()
            .try_into()
            .unwrap_or(u32::MAX);
        cell.human_verified = claims.iter().any(|c| {
            matches!(
                c.entrenchment,
                Some(Entrenchment::UserStated | Entrenchment::Axiom)
            )
        });
        cell.strongest = claims.first().cloned();
        cell.claims = claims;
    }

    let overlay = match &target {
        Some(target) => {
            for (technique, m) in overlay::overlay_matches(graph, target).await? {
                if let Some(cell) = skeleton.cells.get_mut(&technique) {
                    cell.overlay = Some(m);
                }
            }
            Some(overlay::summary(target, skeleton.cells.values()))
        }
        None => None,
    };

    for tactic in &mut skeleton.tactics {
        let column = tactic
            .rows
            .iter()
            .flat_map(|r| std::iter::once(&r.technique).chain(&r.sub_techniques));
        tactic.counts = count(column.filter_map(|id| skeleton.cells.get(id)));
    }
    let retired_claims: Vec<RetiredClaim> = retired_claims.into_values().collect();
    let totals = MatrixTotals {
        counts: count(skeleton.cells.values()),
        claims_on_retired_techniques: retired_claims.len() as u64,
    };

    if skeleton.cells.is_empty() && skeleton.attack_platforms.is_empty() {
        notes.insert(0, NO_ATTACK.to_string());
    } else if declared.is_empty() {
        notes.insert(0, NO_SENSOR_FILE.to_string());
    }

    Ok(Matrix {
        basis: MatrixBasis {
            claims: point.basis(),
            attack: ReferenceBasis::Current,
            sensors: ReferenceBasis::Current,
        },
        platform: req.platform.clone(),
        declared_platforms: declared.into_iter().collect(),
        domains: skeleton.domains,
        attack_version: skeleton.attack_version,
        tactics: skeleton.tactics,
        techniques: skeleton.cells.into_values().collect(),
        totals,
        overlay,
        retired_claims,
        notes,
    })
}

/// Accepts a platform a monitored environment declares or a live technique runs
/// on; otherwise refuses it, naming the spelling that matches ignoring case.
fn check_platform(
    p: &str,
    declared: &BTreeSet<String>,
    attack: &BTreeSet<String>,
) -> Result<(), DetectError> {
    if declared.contains(p) || attack.contains(p) {
        return Ok(());
    }
    let folded = p.to_lowercase();
    let spellings: BTreeSet<&str> = declared
        .iter()
        .chain(attack)
        .filter(|known| known.to_lowercase() == folded)
        .map(String::as_str)
        .collect();
    let message = if spellings.is_empty() {
        format!(
            "platform '{p}' is neither declared by a sensor file nor a platform of a live \
             ATT&CK technique"
        )
    } else {
        let spellings: Vec<&str> = spellings.into_iter().collect();
        format!(
            "platform '{p}' should be spelled '{}'",
            spellings.join("' or '")
        )
    };
    Err(DetectError::InvalidInput {
        field: "platform".into(),
        message,
    })
}

/// A cell's status from its statuses on the evaluation platforms: any blind is
/// blind, else any covered is covered, else unassessed (no platforms included).
pub(crate) fn roll_up(statuses: impl IntoIterator<Item = PlatformStatus>) -> CellStatus {
    let mut covered = false;
    for status in statuses {
        match status {
            PlatformStatus::Blind => return CellStatus::Blind,
            PlatformStatus::Covered => covered = true,
            PlatformStatus::Unassessed => {}
        }
    }
    if covered {
        CellStatus::Covered
    } else {
        CellStatus::Unassessed
    }
}

fn cell_status(status: PlatformStatus) -> CellStatus {
    match status {
        PlatformStatus::Covered => CellStatus::Covered,
        PlatformStatus::Blind => CellStatus::Blind,
        PlatformStatus::Unassessed => CellStatus::Unassessed,
    }
}

/// Strongest first: by entrenchment strength (none below `llm`), then higher
/// confidence (none last), then logic id, then belief id.
fn claim_order(a: &ClaimCell, b: &ClaimCell) -> Ordering {
    let strength = |c: &ClaimCell| c.entrenchment.map_or(-1, |e| i16::from(e.strength()));
    strength(b)
        .cmp(&strength(a))
        .then_with(|| match (a.confidence, b.confidence) {
            (Some(x), Some(y)) => y.total_cmp(&x),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        })
        .then_with(|| a.logic_id.cmp(&b.logic_id))
        .then_with(|| a.belief_id.cmp(&b.belief_id))
}

fn count<'a>(cells: impl Iterator<Item = &'a MatrixCell>) -> StatusCounts {
    let mut counts = StatusCounts::default();
    for cell in cells {
        counts.live += 1;
        match cell.status {
            CellStatus::Covered => counts.covered += 1,
            CellStatus::Blind => counts.blind += 1,
            CellStatus::Unassessed => counts.unassessed += 1,
            CellStatus::Undetected => counts.undetected += 1,
        }
    }
    counts
}

/// `row`'s optional `name`: `None` when absent or null, the value when `get` reads
/// it, and a malformed-row error for any other JSON type.
fn typed<'a, T>(
    row: &'a Value,
    name: &str,
    get: impl Fn(&'a Value) -> Option<T>,
) -> Result<Option<T>, DetectError> {
    match row.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => get(v).map(Some).ok_or_else(|| {
            DetectError::Malformed(format!("a claim row has a wrongly typed `{name}`: {row}"))
        }),
    }
}

/// A visible claim holding at the point.
struct PointClaim {
    cell: ClaimCell,
    technique: String,
    live: bool,
    retired_attack_id: Option<String>,
}

/// Every claim holding at `point` that `actor` may see, one per belief and row.
async fn point_claims(
    graph: &dyn GraphReader,
    actor: &ActorId,
    point: &BitemporalPoint,
) -> Result<Vec<PointClaim>, DetectError> {
    let (mut names, mut values) = point.params();
    names.push("actor".into());
    values.push(GraphValue::from(actor.0.as_str()));
    let rows = graph
        .read(
            &format!(
                "given {}, $actor: string; \
                 match technique-detection (detecting-logic: $d, detected-technique: $t, \
                                            detection-claim: $b); \
                       {} \
                       {} \
                 fetch {{ \"belief_id\": $b.concept-id, \"logic_id\": $d.concept-id, \
                         \"technique_concept_id\": $t.concept-id, \
                         \"retired\": $t.retired-attack-id, \"revoked\": $t.revoked, \
                         \"deprecated\": $t.deprecated, \"retired_at\": $t.retired-at, \
                         \"entrenchment\": $b.entrenchment, \"confidence\": $b.confidence }};",
                point.given_decls(),
                point.holds_clause("$b"),
                visible_to_actor("$b", "c", "actor")
            ),
            &names,
            &values,
        )
        .await?;
    rows.iter()
        .map(|row| {
            let flag =
                |name: &str| Ok::<_, DetectError>(typed(row, name, Value::as_bool)? == Some(true));
            let retired_at = typed(row, "retired_at", Value::as_str)?.is_some();
            let entrenchment = match opt_str(row, "entrenchment") {
                None => None,
                Some(e) => Some(Entrenchment::from_str(&e).ok_or_else(|| {
                    DetectError::Malformed(format!("an unknown entrenchment `{e}`: {row}"))
                })?),
            };
            Ok(PointClaim {
                cell: ClaimCell {
                    belief_id: field(row, "belief_id")?,
                    logic_id: field(row, "logic_id")?,
                    entrenchment,
                    confidence: typed(row, "confidence", Value::as_f64)?,
                },
                technique: field(row, "technique_concept_id")?,
                live: !flag("revoked")? && !flag("deprecated")? && !retired_at,
                retired_attack_id: opt_str(row, "retired"),
            })
        })
        .collect()
}

/// The matrix's structure before any claim is read: every cell undetected and every
/// count zero.
pub(crate) struct Skeleton {
    /// The stored matrices' external ids, e.g. `enterprise-attack`, in matrix order.
    pub(crate) domains: Vec<String>,
    /// The stored collection's ATT&CK version, when exactly one is stored.
    pub(crate) attack_version: Option<String>,
    /// Every platform of a live technique, before any narrowing.
    pub(crate) attack_platforms: BTreeSet<String>,
    pub(crate) tactics: Vec<MatrixTactic>,
    /// The cells by concept id.
    pub(crate) cells: BTreeMap<String, MatrixCell>,
}

/// The display order of a tactic or technique: by attack-id, then the ones without
/// one by concept id.
fn display_key<'a>(attack_id: Option<&'a str>, concept_id: &'a str) -> (bool, &'a str, &'a str) {
    (attack_id.is_none(), attack_id.unwrap_or(""), concept_id)
}

/// The STIX object a stored object's `metadata-json` holds as a JSON string.
fn stored_stix(row: &Value) -> Result<Value, DetectError> {
    let metadata = field(row, "metadata")?;
    let malformed = |why: String| DetectError::Malformed(format!("{why}: {row}"));
    let outer: Value = serde_json::from_str(&metadata)
        .map_err(|e| malformed(format!("metadata-json is not JSON ({e})")))?;
    let stix = outer
        .get("stix-object")
        .and_then(Value::as_str)
        .ok_or_else(|| malformed("metadata-json has no stix-object string".into()))?;
    serde_json::from_str(stix).map_err(|e| malformed(format!("stix-object is not JSON ({e})")))
}

async fn read_all(graph: &dyn GraphReader, query: String) -> Result<Vec<Value>, DetectError> {
    Ok(graph.read(&query, &[], &[]).await?)
}

/// The live stored objects whose STIX type is `$st`, with their `metadata-json`.
fn stored_objects_query() -> String {
    format!(
        "given $st: string; \
         match $m isa cyber-object, has concept-type $ct, has concept-id $mc; $ct == $st; {} \
         fetch {{ \"concept_id\": $mc, \"attack_id\": $m.attack-id, \
                 \"metadata\": $m.metadata-json }};",
        live("m")
    )
}

/// The live stored objects of STIX type `stix_type`.
async fn stored_objects(
    graph: &dyn GraphReader,
    stix_type: &str,
) -> Result<Vec<Value>, DetectError> {
    read(graph, &stored_objects_query(), &["st"], &[stix_type]).await
}

struct TacticRow {
    concept_id: String,
    stix_id: Option<String>,
    attack_id: Option<String>,
    shortname: Option<String>,
    name: Option<String>,
}

/// The matrix structure from six reads: the stored matrices and collection, the
/// live tactics and techniques, and the live `technique-tactic` and
/// `subtechnique-of` pairs. With `platform`, only techniques on it are cells.
pub(crate) async fn skeleton(
    graph: &dyn GraphReader,
    platform: Option<&str>,
) -> Result<Skeleton, DetectError> {
    let matrix_rows = stored_objects(graph, "x-mitre-matrix").await?;
    let collection_rows = stored_objects(graph, "x-mitre-collection").await?;
    let tactic_rows = read_all(
        graph,
        format!(
            "match $x isa tactic, has concept-id $c; {} \
             fetch {{ \"concept_id\": $c, \"stix_id\": $x.stix-id, \"attack_id\": $x.attack-id, \
                     \"shortname\": $x.tactic-shortname, \"name\": $x.title }};",
            live("x")
        ),
    )
    .await?;
    let technique_rows = read_all(
        graph,
        format!(
            "match $t isa attack-pattern, has concept-id $c; {} \
             fetch {{ \"concept_id\": $c, \"attack_id\": $t.attack-id, \"name\": $t.title, \
                     \"platforms\": [ $t.platform ] }};",
            live("t")
        ),
    )
    .await?;
    let technique_tactic_rows = read_all(
        graph,
        format!(
            "match $t isa attack-pattern, has concept-id $tc; {} \
                   $x isa tactic, has concept-id $xc; {} \
                   technique-tactic (technique: $t, tactic: $x); \
             fetch {{ \"technique\": $tc, \"tactic\": $xc }};",
            live("t"),
            live("x")
        ),
    )
    .await?;
    let sub_rows = read_all(
        graph,
        format!(
            "match $s isa attack-pattern, has concept-id $sc; {} \
                   $p isa attack-pattern, has concept-id $pc; {} \
                   subtechnique-of (subtechnique: $s, parent: $p); \
             fetch {{ \"sub\": $sc, \"parent\": $pc }};",
            live("s"),
            live("p")
        ),
    )
    .await?;

    // Matrices by external id, then concept id.
    let mut matrices = Vec::new();
    for row in &matrix_rows {
        let refs: Vec<String> = match stored_stix(row)?.get("tactic_refs") {
            None => Vec::new(),
            Some(refs) => refs
                .as_array()
                .and_then(|refs| refs.iter().map(|r| r.as_str().map(String::from)).collect())
                .ok_or_else(|| {
                    DetectError::Malformed(format!("a matrix's tactic_refs are not strings: {row}"))
                })?,
        };
        matrices.push((opt_str(row, "attack_id"), field(row, "concept_id")?, refs));
    }
    matrices
        .sort_by(|a, b| display_key(a.0.as_deref(), &a.1).cmp(&display_key(b.0.as_deref(), &b.1)));
    let mut domains: Vec<String> = Vec::new();
    for domain in matrices.iter().filter_map(|m| m.0.clone()) {
        if !domains.contains(&domain) {
            domains.push(domain);
        }
    }

    let mut versions = BTreeSet::new();
    for row in &collection_rows {
        if let Some(version) = stored_stix(row)?
            .get("x_mitre_version")
            .and_then(Value::as_str)
        {
            versions.insert(version.to_string());
        }
    }
    let attack_version = match versions.len() {
        1 => versions.into_iter().next(),
        _ => None,
    };

    // Tactics: the matrices' order, each at its first position, then the rest.
    let tactic_list = tactic_rows
        .iter()
        .map(|row| {
            Ok(TacticRow {
                concept_id: field(row, "concept_id")?,
                stix_id: opt_str(row, "stix_id"),
                attack_id: opt_str(row, "attack_id"),
                shortname: opt_str(row, "shortname"),
                name: opt_str(row, "name"),
            })
        })
        .collect::<Result<Vec<_>, DetectError>>()?;
    let by_stix: HashMap<&str, usize> = tactic_list
        .iter()
        .enumerate()
        .filter_map(|(i, t)| t.stix_id.as_deref().map(|s| (s, i)))
        .collect();
    let mut order: Vec<usize> = Vec::new();
    let mut placed = BTreeSet::new();
    for (_, _, refs) in &matrices {
        for r in refs {
            if let Some(&i) = by_stix.get(r.as_str())
                && placed.insert(i)
            {
                order.push(i);
            }
        }
    }
    let mut rest: Vec<usize> = (0..tactic_list.len())
        .filter(|i| !placed.contains(i))
        .collect();
    rest.sort_by(|&a, &b| {
        let (a, b) = (&tactic_list[a], &tactic_list[b]);
        display_key(a.attack_id.as_deref(), &a.concept_id)
            .cmp(&display_key(b.attack_id.as_deref(), &b.concept_id))
    });
    order.extend(rest);

    // Cells: every live technique on the platform.
    let mut attack_platforms = BTreeSet::new();
    let mut cells = BTreeMap::new();
    for row in &technique_rows {
        let platforms = strings(row, "platforms").map_err(DetectError::Malformed)?;
        attack_platforms.extend(platforms.iter().cloned());
        if platform.is_some_and(|p| !platforms.iter().any(|q| q == p)) {
            continue;
        }
        let concept_id = field(row, "concept_id")?;
        cells.insert(
            concept_id.clone(),
            MatrixCell {
                concept_id,
                attack_id: opt_str(row, "attack_id"),
                name: opt_str(row, "name"),
                parent: None,
                sub_techniques: Vec::new(),
                tactics: Vec::new(),
                status: CellStatus::Undetected,
                platforms: Vec::new(),
                rule_count: 0,
                human_verified: false,
                strongest: None,
                claims: Vec::new(),
                overlay: None,
            },
        );
    }
    for row in &sub_rows {
        let (sub, parent) = (field(row, "sub")?, field(row, "parent")?);
        if cells.contains_key(&parent)
            && let Some(cell) = cells.get_mut(&sub)
        {
            cell.parent = Some(parent);
        }
    }
    let attack_ids: HashMap<String, Option<String>> = cells
        .values()
        .map(|c| (c.concept_id.clone(), c.attack_id.clone()))
        .collect();
    let key_of = |id: &String| -> (bool, String, String) {
        let attack = attack_ids.get(id).cloned().flatten();
        (attack.is_none(), attack.unwrap_or_default(), id.clone())
    };
    let children: Vec<(String, String)> = cells
        .values()
        .filter_map(|c| c.parent.clone().map(|p| (p, c.concept_id.clone())))
        .collect();
    for (parent, child) in children {
        if let Some(cell) = cells.get_mut(&parent) {
            cell.sub_techniques.push(child);
        }
    }
    for cell in cells.values_mut() {
        cell.sub_techniques.sort_by_key(&key_of);
    }

    // Columns: each tactic's cells, nested under a parent in the same column.
    let mut members: Vec<BTreeSet<String>> = vec![BTreeSet::new(); tactic_list.len()];
    let tactic_index: HashMap<&str, usize> = tactic_list
        .iter()
        .enumerate()
        .map(|(i, t)| (t.concept_id.as_str(), i))
        .collect();
    for row in &technique_tactic_rows {
        let (technique, tactic) = (field(row, "technique")?, field(row, "tactic")?);
        if let (true, Some(&i)) = (
            cells.contains_key(&technique),
            tactic_index.get(tactic.as_str()),
        ) {
            members[i].insert(technique);
        }
    }
    let mut tactics = Vec::with_capacity(order.len());
    for &i in &order {
        let t = &tactic_list[i];
        let label = t.attack_id.clone().unwrap_or_else(|| t.concept_id.clone());
        let column = &members[i];
        let mut row_heads: Vec<&String> = column
            .iter()
            .filter(|id| {
                cells[*id]
                    .parent
                    .as_ref()
                    .is_none_or(|p| !column.contains(p))
            })
            .collect();
        row_heads.sort_by_key(|id| key_of(id));
        let rows = row_heads
            .into_iter()
            .map(|head| MatrixRow {
                technique: head.clone(),
                sub_techniques: cells[head]
                    .sub_techniques
                    .iter()
                    .filter(|s| column.contains(*s))
                    .cloned()
                    .collect(),
            })
            .collect();
        for id in column {
            if let Some(cell) = cells.get_mut(id) {
                cell.tactics.push(label.clone());
            }
        }
        tactics.push(MatrixTactic {
            concept_id: t.concept_id.clone(),
            attack_id: t.attack_id.clone(),
            shortname: t.shortname.clone(),
            name: t.name.clone(),
            rows,
            counts: StatusCounts::default(),
        });
    }

    Ok(Skeleton {
        domains,
        attack_version,
        attack_platforms,
        tactics,
        cells,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::testing::ScriptedReader;
    use serde_json::{Value, json};

    /// The six skeleton reads' replies, in read order.
    #[derive(Default)]
    struct Fx {
        matrices: Vec<Value>,
        collections: Vec<Value>,
        tactics: Vec<Value>,
        techniques: Vec<Value>,
        technique_tactics: Vec<Value>,
        subs: Vec<Value>,
    }

    impl Fx {
        fn replies(self) -> Vec<Vec<Value>> {
            vec![
                self.matrices,
                self.collections,
                self.tactics,
                self.techniques,
                self.technique_tactics,
                self.subs,
            ]
        }

        fn reader(self) -> ScriptedReader {
            ScriptedReader::new(self.replies())
        }
    }

    /// A stored STIX object's `metadata-json`: the object as a JSON string.
    fn metadata(stix: Value) -> String {
        json!({ "stix-object": stix.to_string() }).to_string()
    }

    fn matrix_object(cid: &str, domain: &str, refs: &[&str]) -> Value {
        json!({ "concept_id": cid, "attack_id": domain,
                "metadata": metadata(json!({ "type": "x-mitre-matrix", "tactic_refs": refs })) })
    }

    fn collection(version: &str) -> Value {
        json!({ "concept_id": "stix/x-mitre-collection/1",
                "metadata": metadata(json!({ "type": "x-mitre-collection",
                                             "x_mitre_version": version })) })
    }

    fn tactic(cid: &str, stix: &str, attack: Option<&str>) -> Value {
        json!({ "concept_id": cid, "stix_id": stix, "attack_id": attack,
                "shortname": cid, "name": cid })
    }

    fn tech(cid: &str, attack: Option<&str>, platforms: &[&str]) -> Value {
        json!({ "concept_id": cid, "attack_id": attack, "name": cid, "platforms": platforms })
    }

    fn tt(technique: &str, tactic: &str) -> Value {
        json!({ "technique": technique, "tactic": tactic })
    }

    fn sub(sub: &str, parent: &str) -> Value {
        json!({ "sub": sub, "parent": parent })
    }

    fn tactic_ids(s: &Skeleton) -> Vec<&str> {
        s.tactics.iter().map(|t| t.concept_id.as_str()).collect()
    }

    fn row(technique: &str, subs: &[&str]) -> MatrixRow {
        MatrixRow {
            technique: technique.into(),
            sub_techniques: subs.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[tokio::test]
    async fn tactics_follow_the_matrix_tactic_refs() {
        let fx = Fx {
            matrices: vec![matrix_object("m", "enterprise-attack", &["x--2", "x--1"])],
            tactics: vec![
                tactic("ta1", "x--1", Some("TA0001")),
                tactic("ta2", "x--2", Some("TA0002")),
            ],
            ..Fx::default()
        };
        let s = skeleton(&fx.reader(), None).await.expect("skeleton");
        assert_eq!(tactic_ids(&s), ["ta2", "ta1"]);
    }

    #[tokio::test]
    async fn a_tactic_in_no_matrix_follows_by_attack_id_then_concept_id() {
        let fx = Fx {
            matrices: vec![matrix_object("m", "enterprise-attack", &["x--9"])],
            tactics: vec![
                tactic("b-none", "x--5", None),
                tactic("ta3", "x--3", Some("TA0003")),
                tactic("a-none", "x--4", None),
                tactic("ta1", "x--1", Some("TA0001")),
                tactic("ta9", "x--9", Some("TA0009")),
            ],
            ..Fx::default()
        };
        let s = skeleton(&fx.reader(), None).await.expect("skeleton");
        assert_eq!(tactic_ids(&s), ["ta9", "ta1", "ta3", "a-none", "b-none"]);
    }

    #[tokio::test]
    async fn two_matrices_order_by_external_id_and_keep_first_position() {
        let fx = Fx {
            matrices: vec![
                matrix_object("m2", "mobile-attack", &["x--1", "x--3"]),
                matrix_object("m1", "enterprise-attack", &["x--2", "x--1"]),
            ],
            tactics: vec![
                tactic("ta1", "x--1", Some("TA0001")),
                tactic("ta2", "x--2", Some("TA0002")),
                tactic("ta3", "x--3", Some("TA0003")),
            ],
            ..Fx::default()
        };
        let s = skeleton(&fx.reader(), None).await.expect("skeleton");
        assert_eq!(tactic_ids(&s), ["ta2", "ta1", "ta3"]);
        assert_eq!(s.domains, ["enterprise-attack", "mobile-attack"]);
    }

    #[tokio::test]
    async fn an_empty_tactic_is_listed() {
        let fx = Fx {
            tactics: vec![tactic("ta1", "x--1", Some("TA0001"))],
            ..Fx::default()
        };
        let s = skeleton(&fx.reader(), None).await.expect("skeleton");
        assert_eq!(tactic_ids(&s), ["ta1"]);
        assert!(s.tactics[0].rows.is_empty());
        assert_eq!(s.tactics[0].counts, StatusCounts::default());
    }

    #[tokio::test]
    async fn a_tactic_without_an_attack_id_is_not_an_error() {
        let fx = Fx {
            tactics: vec![tactic("ta", "x--1", None)],
            techniques: vec![tech("t", Some("T0001"), &["Windows"])],
            technique_tactics: vec![tt("t", "ta")],
            ..Fx::default()
        };
        let s = skeleton(&fx.reader(), None).await.expect("skeleton");
        assert_eq!(s.tactics[0].attack_id, None);
        assert_eq!(s.cells["t"].tactics, ["ta"]);
    }

    #[tokio::test]
    async fn rows_nest_sub_techniques_in_the_same_tactic() {
        let fx = Fx {
            tactics: vec![tactic("ta2", "x--2", Some("TA0002"))],
            techniques: vec![
                tech("sub2", Some("T1059.002"), &["Windows"]),
                tech("t", Some("T1059"), &["Windows"]),
                tech("sub1", Some("T1059.001"), &["Windows"]),
                tech("other", Some("T1053"), &["Windows"]),
            ],
            technique_tactics: vec![
                tt("t", "ta2"),
                tt("sub1", "ta2"),
                tt("sub2", "ta2"),
                tt("other", "ta2"),
            ],
            subs: vec![sub("sub2", "t"), sub("sub1", "t")],
            ..Fx::default()
        };
        let s = skeleton(&fx.reader(), None).await.expect("skeleton");
        assert_eq!(
            s.tactics[0].rows,
            [row("other", &[]), row("t", &["sub1", "sub2"])]
        );
        assert_eq!(s.cells["t"].sub_techniques, ["sub1", "sub2"]);
        assert_eq!(s.cells["sub1"].parent.as_deref(), Some("t"));
        assert_eq!(s.cells["t"].status, CellStatus::Undetected);
    }

    #[tokio::test]
    async fn sub_techniques_follow_attack_id_not_concept_id() {
        // Concept ids sort opposite to the attack-ids, as STIX UUIDs do.
        let fx = Fx {
            tactics: vec![tactic("ta2", "x--2", Some("TA0002"))],
            techniques: vec![
                tech("t", Some("T1059"), &["Windows"]),
                tech("sub/z", Some("T1059.001"), &["Windows"]),
                tech("sub/a", Some("T1059.002"), &["Windows"]),
            ],
            technique_tactics: vec![tt("t", "ta2"), tt("sub/z", "ta2"), tt("sub/a", "ta2")],
            subs: vec![sub("sub/a", "t"), sub("sub/z", "t")],
            ..Fx::default()
        };
        let s = skeleton(&fx.reader(), None).await.expect("skeleton");
        assert_eq!(s.cells["t"].sub_techniques, ["sub/z", "sub/a"]);
        assert_eq!(s.tactics[0].rows, [row("t", &["sub/z", "sub/a"])]);
    }

    #[tokio::test]
    async fn an_orphan_sub_technique_gets_its_own_row() {
        // `sub_a`'s parent is in another column; `sub_b`'s parent is not live.
        let fx = Fx {
            tactics: vec![
                tactic("ta1", "x--1", Some("TA0001")),
                tactic("ta2", "x--2", Some("TA0002")),
            ],
            techniques: vec![
                tech("t", Some("T1000"), &["Windows"]),
                tech("sub_a", Some("T1000.001"), &["Windows"]),
                tech("sub_b", Some("T2000.001"), &["Windows"]),
            ],
            technique_tactics: vec![tt("t", "ta1"), tt("sub_a", "ta2"), tt("sub_b", "ta2")],
            subs: vec![sub("sub_a", "t")],
            ..Fx::default()
        };
        let s = skeleton(&fx.reader(), None).await.expect("skeleton");
        assert_eq!(s.tactics[0].rows, [row("t", &[])]);
        assert_eq!(s.tactics[1].rows, [row("sub_a", &[]), row("sub_b", &[])]);
        assert_eq!(s.cells["sub_a"].parent.as_deref(), Some("t"));
        assert_eq!(s.cells["sub_b"].parent, None);
    }

    #[tokio::test]
    async fn a_technique_without_a_tactic_is_a_cell_in_no_column() {
        let fx = Fx {
            tactics: vec![tactic("ta1", "x--1", Some("TA0001"))],
            techniques: vec![tech("t", Some("T1000"), &["Windows"])],
            ..Fx::default()
        };
        let s = skeleton(&fx.reader(), None).await.expect("skeleton");
        assert!(s.cells["t"].tactics.is_empty());
        assert!(s.tactics[0].rows.is_empty());
    }

    #[tokio::test]
    async fn platform_narrows_the_cells() {
        let fx = Fx {
            tactics: vec![tactic("ta1", "x--1", Some("TA0001"))],
            techniques: vec![
                tech("win", Some("T1000"), &["Windows"]),
                tech("mac", Some("T2000"), &["macOS", "Linux"]),
            ],
            technique_tactics: vec![tt("win", "ta1"), tt("mac", "ta1")],
            ..Fx::default()
        };
        let s = skeleton(&fx.reader(), Some("macOS"))
            .await
            .expect("skeleton");
        assert_eq!(s.cells.keys().collect::<Vec<_>>(), ["mac"]);
        assert_eq!(s.tactics[0].rows, [row("mac", &[])]);
        assert_eq!(
            s.attack_platforms.iter().collect::<Vec<_>>(),
            ["Linux", "Windows", "macOS"]
        );
    }

    #[tokio::test]
    async fn domains_and_attack_version_come_from_the_stored_stix() {
        let fx = Fx {
            matrices: vec![matrix_object("m", "enterprise-attack", &[])],
            collections: vec![collection("20.1")],
            ..Fx::default()
        };
        let s = skeleton(&fx.reader(), None).await.expect("skeleton");
        assert_eq!(s.domains, ["enterprise-attack"]);
        assert_eq!(s.attack_version.as_deref(), Some("20.1"));
    }

    #[tokio::test]
    async fn an_unparseable_matrix_is_malformed() {
        let fx = Fx {
            matrices: vec![json!({ "concept_id": "m", "attack_id": "enterprise-attack",
                                   "metadata": "{\"stix-object\": \"not json\"}" })],
            ..Fx::default()
        };
        assert!(matches!(
            skeleton(&fx.reader(), None).await,
            Err(DetectError::Malformed(_))
        ));
    }

    // ── matrix(): claims, strength, status and counts ──

    use chrono::TimeZone;
    use gecko_extension_api::{ActorId, BitemporalPoint, ClaimsBasis, Entrenchment};

    fn now() -> chrono::DateTime<chrono::Utc> {
        chrono::Utc.with_ymd_and_hms(2026, 12, 6, 0, 0, 0).unwrap()
    }

    fn present() -> BitemporalPoint {
        BitemporalPoint::Present { now: now() }
    }

    fn claim(
        belief: &str,
        logic: &str,
        technique: &str,
        ent: Option<&str>,
        conf: Option<f64>,
    ) -> Value {
        json!({ "belief_id": belief, "logic_id": logic, "technique_concept_id": technique,
                "retired": null, "revoked": null, "deprecated": null, "retired_at": null,
                "entrenchment": ent, "confidence": conf })
    }

    fn platform(p: &str) -> Value {
        json!({ "platform": p })
    }

    /// One tactic holding `t` and its sub-technique `sub`.
    fn one_column() -> Fx {
        Fx {
            tactics: vec![tactic("ta1", "x--1", Some("TA0001"))],
            techniques: vec![
                tech("t", Some("T1000"), &["Windows", "Linux"]),
                tech("sub", Some("T1000.001"), &["Windows"]),
            ],
            technique_tactics: vec![tt("t", "ta1"), tt("sub", "ta1")],
            subs: vec![sub("sub", "t")],
            ..Fx::default()
        }
    }

    /// The skeleton replies of `fx`, then the declared-platform, claim and
    /// evaluator replies.
    fn script(
        fx: Fx,
        claims: Vec<Value>,
        declared: Vec<Value>,
        evaluator: Vec<Vec<Value>>,
    ) -> ScriptedReader {
        let mut replies = fx.replies();
        replies.push(declared);
        replies.push(claims);
        replies.extend(evaluator);
        ScriptedReader::new(replies)
    }

    async fn run(graph: &ScriptedReader, point: &BitemporalPoint) -> Matrix {
        matrix(
            graph,
            &ActorId::new("alice"),
            point,
            &MatrixRequest::default(),
        )
        .await
        .expect("matrix")
    }

    fn cell<'a>(m: &'a Matrix, id: &str) -> &'a MatrixCell {
        m.techniques
            .iter()
            .find(|c| c.concept_id == id)
            .expect("cell")
    }

    fn beliefs(c: &MatrixCell) -> Vec<&str> {
        c.claims.iter().map(|c| c.belief_id.as_str()).collect()
    }

    #[tokio::test]
    async fn strength_does_not_depend_on_row_order() {
        let rows = vec![
            claim("b1", "logic/a", "t", Some("llm"), Some(0.9)),
            claim("b2", "logic/b", "t", Some("user-stated"), Some(0.6)),
            claim("b3", "logic/c", "t", None, None),
        ];
        for rows in [rows.clone(), rows.into_iter().rev().collect()] {
            let m = run(&script(one_column(), rows, vec![], vec![]), &present()).await;
            let t = cell(&m, "t");
            assert_eq!(beliefs(t), ["b2", "b1", "b3"]);
            assert_eq!(t.strongest.as_ref(), t.claims.first());
            assert_eq!(
                t.strongest.as_ref().unwrap().entrenchment,
                Some(Entrenchment::UserStated)
            );
            assert!(t.human_verified);
            assert_eq!(t.rule_count, 3);
        }
    }

    #[tokio::test]
    async fn none_entrenchment_and_confidence_rank_last() {
        let rows = vec![
            claim("b1", "logic/a", "t", None, Some(0.9)),
            claim("b2", "logic/b", "t", Some("llm"), None),
            claim("b3", "logic/c", "t", Some("llm"), Some(0.5)),
        ];
        let m = run(&script(one_column(), rows, vec![], vec![]), &present()).await;
        assert_eq!(beliefs(cell(&m, "t")), ["b3", "b2", "b1"]);
    }

    #[tokio::test]
    async fn equal_strength_ranks_by_confidence_then_logic_then_belief_id() {
        let rows = vec![
            claim("b1", "logic/a", "t", Some("user-stated"), Some(0.5)),
            claim("b2", "logic/b", "t", Some("user-stated"), Some(0.9)),
            claim("b4", "logic/a", "t", Some("user-stated"), Some(0.5)),
            claim("b3", "logic/a", "t", Some("user-stated"), Some(0.5)),
        ];
        for rows in [rows.clone(), rows.into_iter().rev().collect()] {
            let m = run(&script(one_column(), rows, vec![], vec![]), &present()).await;
            let t = cell(&m, "t");
            assert_eq!(beliefs(t), ["b2", "b1", "b3", "b4"]);
            assert_eq!(t.strongest.as_ref().unwrap().logic_id, "logic/b");
            assert_eq!(t.rule_count, 2);
        }
    }

    #[tokio::test]
    async fn tactic_counts_include_sub_techniques() {
        let rows = vec![claim("b1", "logic/a", "sub", Some("llm"), None)];
        let m = run(&script(one_column(), rows, vec![], vec![]), &present()).await;
        assert_eq!(
            m.tactics[0].counts,
            StatusCounts {
                live: 2,
                covered: 0,
                blind: 0,
                unassessed: 1,
                undetected: 1
            }
        );
    }

    #[tokio::test]
    async fn a_claimed_cell_lists_its_platform_statuses() {
        let rows = vec![claim("b1", "logic/a", "t", Some("llm"), None)];
        // The evaluator finds no live analytic for either pair (the scripted
        // reader answers a batched read once per row).
        let m = run(
            &script(
                one_column(),
                rows,
                vec![platform("Windows"), platform("Linux")],
                vec![vec![], vec![]],
            ),
            &present(),
        )
        .await;
        let t = cell(&m, "t");
        assert_eq!(t.status, CellStatus::Unassessed);
        assert_eq!(
            t.platforms,
            [
                PlatformCell {
                    platform: "Linux".into(),
                    status: CellStatus::Unassessed
                },
                PlatformCell {
                    platform: "Windows".into(),
                    status: CellStatus::Unassessed
                },
            ]
        );
        assert!(cell(&m, "sub").platforms.is_empty());
        assert_eq!(m.declared_platforms, ["Linux", "Windows"]);
    }

    #[tokio::test]
    async fn ai_only_is_not_human_verified() {
        let rows = vec![
            claim("b1", "logic/a", "t", Some("llm"), Some(0.4)),
            claim("b2", "logic/b", "t", Some("llm"), Some(0.3)),
        ];
        let m = run(&script(one_column(), rows, vec![], vec![]), &present()).await;
        let t = cell(&m, "t");
        assert_eq!(t.rule_count, 2);
        assert!(!t.human_verified);
    }

    #[test]
    fn status_rolls_up_any_blind_then_any_covered() {
        use super::PlatformStatus::{Blind, Covered, Unassessed};
        assert_eq!(roll_up([Blind, Covered]), CellStatus::Blind);
        assert_eq!(roll_up([Covered, Unassessed]), CellStatus::Covered);
        assert_eq!(roll_up([Unassessed]), CellStatus::Unassessed);
        assert_eq!(roll_up([]), CellStatus::Unassessed);
    }

    #[tokio::test]
    async fn no_declared_platforms_is_unassessed_with_a_note() {
        let rows = vec![claim("b1", "logic/a", "t", Some("llm"), None)];
        let m = run(&script(one_column(), rows, vec![], vec![]), &present()).await;
        assert_eq!(cell(&m, "t").status, CellStatus::Unassessed);
        assert!(m.declared_platforms.is_empty());
        assert_eq!(m.notes.len(), 1, "{:?}", m.notes);
        assert!(m.notes[0].contains("sensor file"), "{:?}", m.notes);
    }

    #[tokio::test]
    async fn evaluator_reads_only_claimed_pairs() {
        // Declared platforms but no claims: no evaluator read is scripted.
        let m = run(
            &script(one_column(), vec![], vec![platform("Windows")], vec![]),
            &present(),
        )
        .await;
        assert!(
            m.techniques
                .iter()
                .all(|c| c.status == CellStatus::Undetected)
        );
        assert!(m.notes.is_empty(), "{:?}", m.notes);
    }

    #[tokio::test]
    async fn a_claim_on_a_retired_technique_is_counted_not_celled() {
        let retired = |belief: &str| {
            let mut c = claim(belief, "logic/a", "old", Some("llm"), None);
            c["revoked"] = json!(true);
            c["retired"] = json!("T9999");
            c
        };
        let m = run(
            &script(
                one_column(),
                vec![retired("b1"), retired("b2")],
                vec![],
                vec![],
            ),
            &present(),
        )
        .await;
        assert_eq!(m.totals.claims_on_retired_techniques, 2);
        assert_eq!(
            m.retired_claims,
            [
                RetiredClaim {
                    belief_id: "b1".into(),
                    logic_id: "logic/a".into(),
                    technique_concept_id: "old".into(),
                    retired_attack_id: Some("T9999".into()),
                },
                RetiredClaim {
                    belief_id: "b2".into(),
                    logic_id: "logic/a".into(),
                    technique_concept_id: "old".into(),
                    retired_attack_id: Some("T9999".into()),
                },
            ]
        );
        assert!(m.techniques.iter().all(|c| c.claims.is_empty()));
    }

    #[tokio::test]
    async fn a_wrongly_typed_claim_field_is_malformed() {
        for (name, value) in [
            ("revoked", json!("yes")),
            ("deprecated", json!(1)),
            ("confidence", json!("high")),
            ("retired_at", json!(true)),
        ] {
            let mut row = claim("b1", "logic/a", "t", Some("llm"), Some(0.5));
            row[name] = value;
            let graph = script(one_column(), vec![row], vec![], vec![]);
            let got = matrix(
                &graph,
                &ActorId::new("alice"),
                &present(),
                &MatrixRequest::default(),
            )
            .await;
            assert!(
                matches!(got, Err(DetectError::Malformed(_))),
                "{name}: {got:?}"
            );
        }
    }

    #[tokio::test]
    async fn totals_count_a_multi_tactic_technique_once() {
        let fx = Fx {
            tactics: vec![
                tactic("ta1", "x--1", Some("TA0001")),
                tactic("ta2", "x--2", Some("TA0002")),
            ],
            techniques: vec![tech("t", Some("T1000"), &["Windows"])],
            technique_tactics: vec![tt("t", "ta1"), tt("t", "ta2")],
            ..Fx::default()
        };
        let rows = vec![claim("b1", "logic/a", "t", Some("llm"), None)];
        let m = run(&script(fx, rows, vec![], vec![]), &present()).await;
        assert_eq!(
            m.totals.counts,
            StatusCounts {
                live: 1,
                unassessed: 1,
                ..StatusCounts::default()
            }
        );
        for t in &m.tactics {
            assert_eq!(t.counts.live, 1);
        }
    }

    #[tokio::test]
    async fn basis_reports_the_point() {
        let point = BitemporalPoint::AsRecorded {
            valid_at: now(),
            recorded_at: now(),
        };
        let m = run(&script(one_column(), vec![], vec![], vec![]), &point).await;
        assert_eq!(m.basis.claims, ClaimsBasis::AsRecorded);
        assert_eq!(m.basis.attack, ReferenceBasis::Current);
        assert_eq!(m.basis.sensors, ReferenceBasis::Current);
        let json = serde_json::to_value(m.basis).unwrap();
        assert_eq!(
            json,
            json!({ "claims": "as-recorded", "attack": "current", "sensors": "current" })
        );
    }

    #[tokio::test]
    async fn no_attack_synced_is_empty_with_a_note() {
        let m = run(
            &script(Fx::default(), vec![], vec![platform("Windows")], vec![]),
            &present(),
        )
        .await;
        assert!(m.tactics.is_empty());
        assert!(m.techniques.is_empty());
        assert_eq!(m.notes.len(), 1, "{:?}", m.notes);
        assert!(m.notes[0].contains("ATT&CK"), "{:?}", m.notes);
    }

    async fn on(fx: Fx, declared: Vec<Value>, p: &str) -> Result<Matrix, DetectError> {
        let req = MatrixRequest {
            platform: Some(p.into()),
            overlay: None,
        };
        let graph = script(fx, vec![], declared, vec![]);
        let out = matrix(&graph, &ActorId::new("alice"), &present(), &req).await;
        if out.is_err() {
            graph.discard_rest();
        }
        out
    }

    fn refused(r: Result<Matrix, DetectError>) -> String {
        match r {
            Err(DetectError::InvalidInput { field, message }) => {
                assert_eq!(field, "platform");
                message
            }
            other => panic!("expected InvalidInput, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn no_sensor_file_and_a_platform_give_one_note() {
        let m = on(one_column(), vec![], "Linux")
            .await
            .expect("attack platform");
        assert_eq!(m.notes.len(), 1, "{:?}", m.notes);
    }

    #[tokio::test]
    async fn a_blank_or_padded_platform_is_refused_before_any_read() {
        for p in ["", " ", " Windows", "Windows "] {
            let req = MatrixRequest {
                platform: Some(p.into()),
                overlay: None,
            };
            let graph = ScriptedReader::new(vec![]);
            refused(matrix(&graph, &ActorId::new("alice"), &present(), &req).await);
        }
    }

    #[tokio::test]
    async fn a_platform_must_be_declared_or_known_to_attack() {
        let hint = refused(on(one_column(), vec![platform("macOS")], "windows").await);
        assert!(hint.contains("'Windows'"), "{hint}");
        let hint = refused(on(one_column(), vec![platform("macOS")], "MACOS").await);
        assert!(hint.contains("'macOS'"), "{hint}");
        refused(on(one_column(), vec![], "Nope").await);

        let declared_only = on(one_column(), vec![platform("macOS")], "macOS")
            .await
            .expect("declared");
        assert!(declared_only.techniques.is_empty());
        assert!(declared_only.notes.is_empty(), "{:?}", declared_only.notes);
        let attack_only = on(one_column(), vec![platform("macOS")], "Linux")
            .await
            .expect("attack");
        assert_eq!(attack_only.techniques.len(), 1);
        assert!(
            attack_only.notes.iter().any(|n| n.contains("'Linux'")),
            "{:?}",
            attack_only.notes
        );
    }
}
