//! The ATT&CK coverage matrix: every live tactic as a column in the stored matrix
//! order, every live technique and sub-technique as a cell listed once, and each
//! cell's status from the visible claims holding at a bitemporal point.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use gecko_extension_api::GraphReader;
use serde_json::Value;

use super::telemetry::strings;
use super::{
    CellStatus, DetectError, MatrixCell, MatrixRow, MatrixTactic, StatusCounts, field, live,
    opt_str,
};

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

/// The live stored objects of STIX type `stix_type`, with their `metadata-json`.
fn stored_objects_query(stix_type: &str) -> String {
    format!(
        "match $m isa cyber-object, has concept-type $ct, has concept-id $mc; \
               $ct == \"{stix_type}\"; {} \
         fetch {{ \"concept_id\": $mc, \"attack_id\": $m.attack-id, \
                 \"metadata\": $m.metadata-json }};",
        live("m")
    )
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
    let matrix_rows = read_all(graph, stored_objects_query("x-mitre-matrix")).await?;
    let collection_rows = read_all(graph, stored_objects_query("x-mitre-collection")).await?;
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
    let key_of = |cells: &BTreeMap<String, MatrixCell>, id: &str| -> (bool, String, String) {
        let attack = cells.get(id).and_then(|c| c.attack_id.clone());
        (attack.is_none(), attack.unwrap_or_default(), id.to_string())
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
    let snapshot = cells.clone();
    for cell in cells.values_mut() {
        cell.sub_techniques.sort_by_key(|id| key_of(&snapshot, id));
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
                snapshot[*id]
                    .parent
                    .as_ref()
                    .is_none_or(|p| !column.contains(p))
            })
            .collect();
        row_heads.sort_by_key(|id| key_of(&snapshot, id));
        let rows = row_heads
            .into_iter()
            .map(|head| MatrixRow {
                technique: head.clone(),
                sub_techniques: snapshot[head]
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

    fn matrix(cid: &str, domain: &str, refs: &[&str]) -> Value {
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
            matrices: vec![matrix("m", "enterprise-attack", &["x--2", "x--1"])],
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
            matrices: vec![matrix("m", "enterprise-attack", &["x--9"])],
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
                matrix("m2", "mobile-attack", &["x--1", "x--3"]),
                matrix("m1", "enterprise-attack", &["x--2", "x--1"]),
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
            matrices: vec![matrix("m", "enterprise-attack", &[])],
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
}
