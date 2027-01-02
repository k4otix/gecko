//! The writes that store and remove what a source says.
//!
//! They run after the core's own writes of the same sync. A core that deletes or retires the
//! source's concept has by then deleted its `intel-content` and its statements with it, and
//! one that updates the concept has left both. So one [`sweep`] serves an import and a
//! removal: whatever hangs from a record without a source goes, and then the record.

use std::collections::BTreeMap;

use gecko_extension_api::{GraphValue, GraphWrite};

use super::{Content, Record, Statement, source_id};

/// Replaces all that the source `name` said with `content`.
pub fn import_writes(name: &str, content: &Content) -> Vec<GraphWrite> {
    let mut writes = sweep(name);
    writes.extend(record_writes(name, content));
    writes.extend(statement_writes(name, content));
    writes.push(each(
        "given $a: string, $b: string; \
         match $xk isa record-key; $xk == $a; \
               $yk isa record-key; $yk == $b; \
         match $x isa intel-record, has $xk; \
               $y isa intel-record, has $yk; \
         insert $m isa intel-mention, links (naming: $x, named: $y);",
        &["a", "b"],
        content
            .mentions
            .iter()
            .map(|(naming, named)| vec![key(name, naming), key(name, named)])
            .collect(),
    ));
    writes.push(each(
        "given $a: string, $b: string, $w: string; \
         match $xk isa record-key; $xk == $a; \
               $yk isa record-key; $yk == $b; \
         match $x isa intel-record, has $xk; \
               $y isa intel-record, has $yk; \
         insert $n isa intel-next, links (before: $x, after: $y), has next-when == $w;",
        &["a", "b", "w"],
        content
            .next
            .iter()
            .map(|(before, after, when)| {
                vec![key(name, before), key(name, after), when.as_str().into()]
            })
            .collect(),
    ));
    writes.retain(|w| !w.rows.is_empty());
    writes
}

/// Removes all that the source `name` said, and its bundle unless that still holds a concept:
/// the source, retired because a belief refers to it.
pub fn removal_writes(name: &str) -> Vec<GraphWrite> {
    let mut writes = sweep(name);
    writes.push(GraphWrite::single(
        "given $n: string; \
         match $b isa bundle, has bundle-name $bn; $bn == $n; \
               not { containment (container: $b); }; \
         delete $b;",
        vec!["n".into()],
        vec![source_id(name).into()],
    ));
    writes
}

/// Takes the source `name` off its records, then deletes every record without a source, with
/// its statements, mentions and arrows. That covers the records of a source whose bundle another
/// sync took over, too.
fn sweep(name: &str) -> Vec<GraphWrite> {
    const ORPHAN: &str = "match $r isa intel-record; not { intel-content (record: $r); };";
    vec![
        GraphWrite::single(
            "given $s: string; \
             match $id isa concept-id; $id == $s; \
             match $source isa intel-source, has $id; \
                   $c isa intel-content, links (source: $source); \
             delete $c;",
            vec!["s".into()],
            vec![source_id(name).into()],
        ),
        GraphWrite::plain(format!(
            "{ORPHAN} $x isa intel-statement, links ($r); delete $x;"
        )),
        GraphWrite::plain(format!(
            "{ORPHAN} $x isa intel-mention, links ($r); delete $x;"
        )),
        GraphWrite::plain(format!(
            "{ORPHAN} $x isa intel-next, links ($r); delete $x;"
        )),
        GraphWrite::plain(format!("{ORPHAN} delete $r;")),
    ]
}

type RecordScalar = (
    &'static str,
    &'static str,
    fn(&Record) -> Option<GraphValue>,
);

const RECORD_SCALARS: [RecordScalar; 17] = [
    ("stix-id", "string", |r| {
        r.stix_id.as_deref().map(GraphValue::from)
    }),
    ("attack-id", "string", |r| {
        r.attack_id.as_deref().map(GraphValue::from)
    }),
    ("cve-id", "string", |r| {
        r.cve_id.as_deref().map(GraphValue::from)
    }),
    ("title", "string", |r| {
        r.title.as_deref().map(GraphValue::from)
    }),
    ("description", "string", |r| {
        r.description.as_deref().map(GraphValue::from)
    }),
    ("stix-pattern", "string", |r| {
        r.pattern.as_deref().map(GraphValue::from)
    }),
    ("report-author", "string", |r| {
        r.author.as_deref().map(GraphValue::from)
    }),
    ("flow-scope", "string", |r| {
        r.scope.as_deref().map(GraphValue::from)
    }),
    ("step-tactic", "string", |r| {
        r.tactic.as_deref().map(GraphValue::from)
    }),
    ("ioc-type", "string", |r| {
        r.observable.as_ref().map(|o| GraphValue::from(o.0))
    }),
    ("ioc-value", "string", |r| {
        r.observable
            .as_ref()
            .map(|o| GraphValue::from(o.1.as_str()))
    }),
    ("stub", "boolean", |r| {
        r.stub.then_some(GraphValue::Boolean(true))
    }),
    ("step-confidence", "integer", |r| {
        r.step_confidence.map(GraphValue::Long)
    }),
    ("valid-until", "datetime", |r| {
        r.valid_until.map(GraphValue::Datetime)
    }),
    ("published", "datetime", |r| {
        r.published.map(GraphValue::Datetime)
    }),
    ("step-began", "datetime", |r| {
        r.began.map(GraphValue::Datetime)
    }),
    ("step-ended", "datetime", |r| {
        r.ended.map(GraphValue::Datetime)
    }),
];

/// The records, grouped by present scalar attributes so each record is inserted with all of its
/// scalar attributes and tied to its source in one write, followed by multi-valued `other-name`.
fn record_writes(name: &str, content: &Content) -> Vec<GraphWrite> {
    let source = source_id(name);
    let mut by_mask: BTreeMap<u32, Vec<Vec<GraphValue>>> = BTreeMap::new();
    for (k, r) in &content.records {
        let mut mask = 0u32;
        let mut row = vec![
            GraphValue::from(source.as_str()),
            key(name, k),
            r.kind.as_str().into(),
        ];
        for (bit, (_, _, value_of)) in RECORD_SCALARS.iter().enumerate() {
            if let Some(val) = value_of(r) {
                mask |= 1u32 << bit;
                row.push(val);
            }
        }
        by_mask.entry(mask).or_default().push(row);
    }

    let mut writes: Vec<GraphWrite> = by_mask
        .into_iter()
        .map(|(mask, rows)| {
            let mut decls = String::from("$s: string, $k: string, $kind: string");
            let mut vars = vec!["s".to_string(), "k".to_string(), "kind".to_string()];
            let mut attrs = String::new();
            for (bit, (attr, value_type, _)) in RECORD_SCALARS.iter().enumerate() {
                if (mask & (1u32 << bit)) != 0 {
                    let var = format!("v{bit}");
                    decls.push_str(&format!(", ${var}: {value_type}"));
                    attrs.push_str(&format!(", has {attr} == ${var}"));
                    vars.push(var);
                }
            }
            GraphWrite {
                query: format!(
                    "given {decls}; \
                     match $id isa concept-id; $id == $s; \
                     match $source isa intel-source, has $id; \
                     insert $r isa intel-record, has record-key == $k, \
                            has stix-kind == $kind{attrs}; \
                            $c isa intel-content, links (source: $source, record: $r);"
                ),
                vars,
                rows,
                expect_rows: Some(1),
            }
        })
        .collect();

    let other_names = content
        .records
        .iter()
        .flat_map(|(k, r)| {
            r.other_names
                .iter()
                .map(|n| vec![key(name, k), n.as_str().into()])
        })
        .collect();
    writes.push(set("intel-record", "other-name", "string", other_names));
    writes
}

type StatementScalar = (
    &'static str,
    &'static str,
    fn(&Statement) -> Option<GraphValue>,
);

const STATEMENT_SCALARS: [StatementScalar; 4] = [
    ("statement-text", "string", |s| {
        s.text.as_deref().map(GraphValue::from)
    }),
    ("stix-confidence", "integer", |s| {
        s.confidence.map(GraphValue::Long)
    }),
    ("stated-from", "datetime", |s| {
        s.start.map(GraphValue::Datetime)
    }),
    ("stated-until", "datetime", |s| {
        s.stop.map(GraphValue::Datetime)
    }),
];

/// The statements, grouped by present optional scalar attributes so each statement is inserted
/// with all of its attributes in one write.
fn statement_writes(name: &str, content: &Content) -> Vec<GraphWrite> {
    let source = source_id(name);
    let mut by_mask: BTreeMap<u8, Vec<Vec<GraphValue>>> = BTreeMap::new();
    for (id, s) in &content.statements {
        let mut mask = 0u8;
        let mut row = vec![
            GraphValue::from(source.as_str()),
            key(name, id),
            id.as_str().into(),
            s.verb.as_str().into(),
            key(name, &s.subject),
            key(name, &s.object),
        ];
        for (bit, (_, _, value_of)) in STATEMENT_SCALARS.iter().enumerate() {
            if let Some(val) = value_of(s) {
                mask |= 1u8 << bit;
                row.push(val);
            }
        }
        by_mask.entry(mask).or_default().push(row);
    }

    by_mask
        .into_iter()
        .map(|(mask, rows)| {
            let mut decls = String::from(
                "$s: string, $k: string, $stix: string, $v: string, $a: string, $b: string",
            );
            let mut vars = vec![
                "s".to_string(),
                "k".to_string(),
                "stix".to_string(),
                "v".to_string(),
                "a".to_string(),
                "b".to_string(),
            ];
            let mut attrs = String::new();
            for (bit, (attr, value_type, _)) in STATEMENT_SCALARS.iter().enumerate() {
                if (mask & (1u8 << bit)) != 0 {
                    let var = format!("v{bit}");
                    decls.push_str(&format!(", ${var}: {value_type}"));
                    attrs.push_str(&format!(", has {attr} == ${var}"));
                    vars.push(var);
                }
            }
            GraphWrite {
                query: format!(
                    "given {decls}; \
                     match $id isa concept-id; $id == $s; \
                           $xk isa record-key; $xk == $a; \
                           $yk isa record-key; $yk == $b; \
                     match $source isa intel-source, has $id; \
                           $x isa intel-record, has $xk; \
                           $y isa intel-record, has $yk; \
                     insert $r isa intel-statement, \
                            links (subject: $x, object: $y, stated-by: $source), \
                            has record-key == $k, has stix-id == $stix, \
                            has stix-verb == $v{attrs};"
                ),
                vars,
                rows,
                expect_rows: Some(1),
            }
        })
        .collect()
}

/// Gives instances of `ty`, by `record-key`, a value of `attr`. The three names are this
/// module's own, never input.
fn set(ty: &str, attr: &str, value_type: &str, rows: Vec<Vec<GraphValue>>) -> GraphWrite {
    each(
        &format!(
            "given $k: string, $v: {value_type}; \
             match $rk isa record-key; $rk == $k; \
             match $r isa {ty}, has $rk; \
             insert $r has {attr} == $v;"
        ),
        &["k", "v"],
        rows,
    )
}

/// A write that must match once for each row: a row whose ends are not there fails the sync.
fn each(query: &str, vars: &[&str], rows: Vec<Vec<GraphValue>>) -> GraphWrite {
    GraphWrite {
        query: query.to_string(),
        vars: vars.iter().map(|v| v.to_string()).collect(),
        rows,
        expect_rows: Some(1),
    }
}

/// A record's or statement's `record-key`: a source's keys never meet another's, since a
/// source's name has no colon.
fn key(name: &str, k: &str) -> GraphValue {
    format!("{name}:{k}").into()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use chrono::Utc;

    use super::*;
    use crate::intel::When;

    #[test]
    fn scalar_attributes_are_attached_in_initial_insert_and_joins_are_key_first() {
        let mut content = Content::default();
        content.records.insert(
            "a".into(),
            Record {
                kind: "intrusion-set".into(),
                stix_id: Some("intrusion-set--1".into()),
                attack_id: Some("G0001".into()),
                title: Some("Alpha".into()),
                other_names: BTreeSet::from(["Alias1".into(), "Alias2".into()]),
                ..Record::default()
            },
        );
        content.records.insert(
            "b".into(),
            Record {
                kind: "intrusion-set".into(),
                stix_id: Some("intrusion-set--2".into()),
                attack_id: Some("G0002".into()),
                title: Some("Beta".into()),
                ..Record::default()
            },
        );
        content.statements.insert(
            "rel-1".into(),
            Statement {
                subject: "a".into(),
                object: "b".into(),
                verb: "uses".into(),
                text: Some("uses it".into()),
                confidence: Some(80),
                start: Some(Utc::now()),
                stop: None,
            },
        );
        content.mentions.insert(("a".into(), "b".into()));
        content.next.insert(("a".into(), "b".into(), When::Then));

        let writes = import_writes("s", &content);
        let record_inserts: Vec<_> = writes
            .iter()
            .filter(|w| w.query.contains("insert $r isa intel-record"))
            .collect();
        // Both records share the same scalar bitmask, so one batched insert covers both.
        assert_eq!(record_inserts.len(), 1);
        assert_eq!(record_inserts[0].rows.len(), 2);
        assert_eq!(record_inserts[0].expect_rows, Some(1));
        assert!(record_inserts[0].query.contains("has stix-id =="));
        assert!(record_inserts[0].query.contains("has attack-id =="));
        assert!(record_inserts[0].query.contains("has title =="));
        assert!(record_inserts[0].query.contains(
            "match $id isa concept-id; $id == $s; match $source isa intel-source, has $id;"
        ));

        // Only multi-valued `other-name` uses `set()`.
        let set_writes: Vec<_> = writes
            .iter()
            .filter(|w| w.query.contains("insert $r has "))
            .collect();
        assert_eq!(set_writes.len(), 1);
        assert!(set_writes[0].query.contains("has other-name == $v"));
        assert!(
            set_writes[0].query.contains(
                "match $rk isa record-key; $rk == $k; match $r isa intel-record, has $rk;"
            )
        );

        // Statements attach optional scalars directly and use 2-stage key-first match.
        let stmt = writes
            .iter()
            .find(|w| w.query.contains("insert $r isa intel-statement"))
            .expect("statement write");
        assert_eq!(stmt.expect_rows, Some(1));
        assert!(stmt.query.contains("has statement-text =="));
        assert!(stmt.query.contains("has stix-confidence =="));
        assert!(stmt.query.contains("has stated-from =="));
        assert!(!stmt.query.contains("has stated-until =="));
        assert!(stmt.query.contains("match $id isa concept-id; $id == $s;"));
        assert!(
            stmt.query
                .contains("match $source isa intel-source, has $id;")
        );

        for needle in ["insert $m isa intel-mention", "insert $n isa intel-next"] {
            let w = writes
                .iter()
                .find(|w| w.query.contains(needle))
                .expect(needle);
            assert_eq!(w.expect_rows, Some(1));
            assert!(
                w.query.contains(
                    "match $xk isa record-key; $xk == $a; $yk isa record-key; $yk == $b; \
                     match $x isa intel-record, has $xk; $y isa intel-record, has $yk;"
                ),
                "{}",
                w.query
            );
        }
    }
}
