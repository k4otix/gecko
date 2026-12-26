//! The export and its file: JSON lines, a header first, then one item a line, then the count
//! of each kind. A file that lacks its last line, or whose counts are not those of its lines,
//! is refused, so a copy cut short is never taken for a whole one.

use std::collections::BTreeMap;
use std::io::{BufRead, Write};

use gecko_extension_api::GraphValue;
use serde::{Deserialize, Serialize};

use crate::{Error, Result};

const FORMAT: &str = "gecko-memory-export";
const VERSION: u32 = 1;

/// The values of each attribute, by label.
pub type Attrs = BTreeMap<String, Vec<GraphValue>>;

/// Everything the memory layer of a database holds but its embeddings, which are derived
/// from the texts.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Export {
    pub entities: Vec<Entity>,
    pub relations: Vec<Relation>,
}

/// A memory item, an agent or a run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entity {
    /// Its exact type.
    pub kind: String,
    /// The value of its key.
    pub id: String,
    /// Its other attributes.
    pub attrs: Attrs,
}

/// A relation that links a memory item, an extension's included.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Relation {
    /// Its exact type.
    pub kind: String,
    pub attrs: Attrs,
    pub players: Vec<Player>,
}

/// A node a relation links, named by its key.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Player {
    pub role: String,
    /// Its exact type.
    pub kind: String,
    /// The label of its key attribute.
    pub key: String,
    pub id: GraphValue,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Line {
    Header { format: String, version: u32 },
    Entity(Entity),
    Relation(Relation),
    End { counts: BTreeMap<String, u64> },
}

impl Export {
    /// How many items of each kind it holds.
    pub fn counts(&self) -> BTreeMap<String, u64> {
        let kinds = self.entities.iter().map(|e| &e.kind);
        let mut counts = BTreeMap::new();
        for kind in kinds.chain(self.relations.iter().map(|r| &r.kind)) {
            *counts.entry(kind.clone()).or_default() += 1;
        }
        counts
    }
}

/// Writes `export` to `out`.
pub fn write(export: &Export, mut out: impl Write) -> std::io::Result<()> {
    let header = Line::Header {
        format: FORMAT.to_owned(),
        version: VERSION,
    };
    let entities = export.entities.iter().cloned().map(Line::Entity);
    let relations = export.relations.iter().cloned().map(Line::Relation);
    let end = Line::End {
        counts: export.counts(),
    };
    for line in [header]
        .into_iter()
        .chain(entities)
        .chain(relations)
        .chain([end])
    {
        serde_json::to_writer(&mut out, &line)?;
        out.write_all(b"\n")?;
    }
    Ok(())
}

/// Reads the export in `input`, or refuses a file that is not whole.
pub fn read(input: impl BufRead) -> Result<Export> {
    let mut lines = input.lines().enumerate().map(|(n, line)| {
        let line = line.map_err(|e| Error::File(e.to_string()))?;
        serde_json::from_str(&line).map_err(|e| Error::File(format!("line {}: {e}", n + 1)))
    });
    match lines.next().transpose()? {
        Some(Line::Header { format, version }) if format == FORMAT => {
            if version != VERSION {
                return unusable(format!("it is of version {version}, not {VERSION}"));
            }
        }
        _ => return unusable("it does not start with the header of an export"),
    }
    let mut export = Export::default();
    while let Some(line) = lines.next() {
        match line? {
            Line::Header { .. } => return unusable("it has a second header"),
            Line::Entity(entity) => export.entities.push(entity),
            Line::Relation(relation) => export.relations.push(relation),
            Line::End { counts } => {
                if lines.next().is_some() {
                    return unusable("it goes on after its last line");
                }
                if counts != export.counts() {
                    return unusable("it does not hold the count of each kind that it states");
                }
                return Ok(export);
            }
        }
    }
    unusable("its last line is missing, so it was cut short")
}

fn unusable<T>(why: impl std::fmt::Display) -> Result<T> {
    Err(Error::File(why.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Export {
        let time = "2026-01-02T03:04:05.123456789Z".parse().unwrap();
        let attrs = Attrs::from([
            ("t".into(), vec![GraphValue::Datetime(time)]),
            // Without exact parsing the first reads back one digit off.
            (
                "d".into(),
                vec![
                    GraphValue::Double(0.19844004278856286),
                    GraphValue::Double(1.0),
                ],
            ),
            (
                "s".into(),
                vec![GraphValue::String("two\nlines \"quoted\"".into())],
            ),
            (
                "n".into(),
                vec![GraphValue::Long(i64::MIN), GraphValue::Boolean(true)],
            ),
        ]);
        Export {
            entities: vec![Entity {
                kind: "belief".into(),
                id: "mem/bel/1".into(),
                attrs: attrs.clone(),
            }],
            relations: vec![Relation {
                kind: "gauge".into(),
                attrs,
                players: vec![Player {
                    role: "target".into(),
                    kind: "target".into(),
                    key: "target-ref".into(),
                    id: GraphValue::Long(7),
                }],
            }],
        }
    }

    fn written(export: &Export) -> String {
        let mut out = Vec::new();
        write(export, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    /// catches: a value that changes on its way through the file.
    #[test]
    fn a_written_export_reads_back_the_same() {
        let text = written(&sample());
        assert_eq!(text.lines().count(), 4, "one item a line: {text}");
        assert_eq!(read(text.as_bytes()).unwrap(), sample());
    }

    /// catches: a file cut short, put together or written by another version, imported as if
    /// it were whole.
    #[test]
    fn a_file_that_is_not_whole_is_refused() {
        let text = written(&sample());
        let lines: Vec<&str> = text.lines().collect();
        let [header, entity, relation, end] = lines[..] else {
            panic!("four lines: {text}");
        };
        let other_version = header.replace("\"version\":1", "\"version\":2");
        for (file, why) in [
            (vec![], "header"),
            (vec![entity, relation, end], "header"),
            (
                vec![other_version.as_str(), entity, relation, end],
                "version 2",
            ),
            (vec![header, entity, relation], "last line"),
            (vec![header, entity, end], "count"),
            (vec![header, entity, entity, relation, end], "count"),
            (vec![header, entity, relation, end, entity], "after"),
            (vec![header, &entity[..entity.len() / 2]], "line 2"),
        ] {
            match read(file.join("\n").as_bytes()) {
                Err(Error::File(message)) => assert!(message.contains(why), "{why}: {message}"),
                other => panic!("{why}: {other:?}"),
            }
        }
    }
}
