//! The writes that store and remove what a source says.
//!
//! They run after the core's own writes of the same sync. A core that deletes or retires the
//! source's concept has by then deleted its `intel-content` and its statements with it, and
//! one that updates the concept has left both. So one [`sweep`] serves an import and a
//! removal: whatever hangs from a record without a source goes, and then the record.

use chrono::{DateTime, Utc};
use gecko_extension_api::{GraphValue, GraphWrite};

use super::{Content, Record, Statement, source_id};

/// Replaces all that the source `name` said with `content`.
pub fn import_writes(name: &str, content: &Content) -> Vec<GraphWrite> {
    let mut writes = sweep(name);
    writes.extend(record_writes(name, content));
    writes.extend(statement_writes(name, content));
    writes.push(each(
        "given $a: string, $b: string; \
         match $x isa intel-record, has record-key $xk; $xk == $a; \
               $y isa intel-record, has record-key $yk; $yk == $b; \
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
         match $x isa intel-record, has record-key $xk; $xk == $a; \
               $y isa intel-record, has record-key $yk; $yk == $b; \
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
             match $source isa intel-source, has concept-id $id; $id == $s; \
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

/// The records, each tied to the source by the query that inserts it, then their attributes.
fn record_writes(name: &str, content: &Content) -> Vec<GraphWrite> {
    let mut writes = vec![each(
        "given $s: string, $k: string, $kind: string; \
         match $source isa intel-source, has concept-id $id; $id == $s; \
         insert $r isa intel-record, has record-key == $k, has stix-kind == $kind; \
                $c isa intel-content, links (source: $source, record: $r);",
        &["s", "k", "kind"],
        content
            .records
            .iter()
            .map(|(k, r)| vec![source_id(name).into(), key(name, k), r.kind.as_str().into()])
            .collect(),
    )];
    let attribute = |attr: &str, value_type: &str, values: &dyn Fn(&Record) -> Vec<GraphValue>| {
        let rows = content
            .records
            .iter()
            .flat_map(|(k, r)| values(r).into_iter().map(|value| vec![key(name, k), value]));
        set("intel-record", attr, value_type, rows.collect())
    };
    type Text = fn(&Record) -> Option<&str>;
    let texts: [(&str, Text); 11] = [
        ("stix-id", |r| r.stix_id.as_deref()),
        ("attack-id", |r| r.attack_id.as_deref()),
        ("cve-id", |r| r.cve_id.as_deref()),
        ("title", |r| r.title.as_deref()),
        ("description", |r| r.description.as_deref()),
        ("stix-pattern", |r| r.pattern.as_deref()),
        ("report-author", |r| r.author.as_deref()),
        ("flow-scope", |r| r.scope.as_deref()),
        ("step-tactic", |r| r.tactic.as_deref()),
        ("ioc-type", |r| r.observable.as_ref().map(|o| o.0)),
        ("ioc-value", |r| r.observable.as_ref().map(|o| o.1.as_str())),
    ];
    for (attr, text) in texts {
        writes.push(attribute(attr, "string", &|r| {
            text(r).map(GraphValue::from).into_iter().collect()
        }));
    }
    writes.push(attribute("other-name", "string", &|r| {
        r.other_names.iter().map(|n| n.as_str().into()).collect()
    }));
    writes.push(attribute("stub", "boolean", &|r| {
        r.stub
            .then_some(GraphValue::Boolean(true))
            .into_iter()
            .collect()
    }));
    writes.push(attribute("step-confidence", "integer", &|r| {
        r.step_confidence
            .map(GraphValue::Long)
            .into_iter()
            .collect()
    }));
    type Time = fn(&Record) -> Option<DateTime<Utc>>;
    let times: [(&str, Time); 4] = [
        ("valid-until", |r| r.valid_until),
        ("published", |r| r.published),
        ("step-began", |r| r.began),
        ("step-ended", |r| r.ended),
    ];
    for (attr, at) in times {
        writes.push(attribute(attr, "datetime", &|r| time(at(r))));
    }
    writes
}

/// The statements, then their attributes.
fn statement_writes(name: &str, content: &Content) -> Vec<GraphWrite> {
    let mut writes = vec![each(
        "given $s: string, $k: string, $stix: string, $v: string, $a: string, $b: string; \
         match $source isa intel-source, has concept-id $id; $id == $s; \
               $x isa intel-record, has record-key $xk; $xk == $a; \
               $y isa intel-record, has record-key $yk; $yk == $b; \
         insert $r isa intel-statement, links (subject: $x, object: $y, stated-by: $source), \
                has record-key == $k, has stix-id == $stix, has stix-verb == $v;",
        &["s", "k", "stix", "v", "a", "b"],
        content
            .statements
            .iter()
            .map(|(id, s)| {
                vec![
                    source_id(name).into(),
                    key(name, id),
                    id.as_str().into(),
                    s.verb.as_str().into(),
                    key(name, &s.subject),
                    key(name, &s.object),
                ]
            })
            .collect(),
    )];
    let attribute =
        |attr: &str, value_type: &str, values: &dyn Fn(&Statement) -> Vec<GraphValue>| {
            let rows = content.statements.iter().flat_map(|(id, s)| {
                values(s)
                    .into_iter()
                    .map(|value| vec![key(name, id), value])
            });
            set("intel-statement", attr, value_type, rows.collect())
        };
    writes.push(attribute("statement-text", "string", &|s| {
        s.text
            .as_deref()
            .map(GraphValue::from)
            .into_iter()
            .collect()
    }));
    writes.push(attribute("stix-confidence", "integer", &|s| {
        s.confidence.map(GraphValue::Long).into_iter().collect()
    }));
    writes.push(attribute("stated-from", "datetime", &|s| time(s.start)));
    writes.push(attribute("stated-until", "datetime", &|s| time(s.stop)));
    writes
}

/// Gives instances of `ty`, by `record-key`, a value of `attr`. The three names are this
/// module's own, never input.
fn set(ty: &str, attr: &str, value_type: &str, rows: Vec<Vec<GraphValue>>) -> GraphWrite {
    each(
        &format!(
            "given $k: string, $v: {value_type}; \
             match $r isa {ty}, has record-key $rk; $rk == $k; \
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

fn time(at: Option<DateTime<Utc>>) -> Vec<GraphValue> {
    at.map(GraphValue::Datetime).into_iter().collect()
}
