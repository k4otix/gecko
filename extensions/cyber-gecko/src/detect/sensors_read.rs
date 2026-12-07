//! The sensors panel: the declared platforms, every live sensor as its sensor file
//! described it, and the fallback components that match no data component.

use gecko_extension_api::GraphReader;
use serde_json::Value;

use super::telemetry::{declared_platforms, strings};
use super::{DetectError, SensorRow, Sensors, live, opt_str, row_str, stale_sensor_components};

/// The declared platforms, the live sensors sorted by concept id, and their stale
/// fallback components.
pub async fn sensors(graph: &dyn GraphReader) -> Result<Sensors, DetectError> {
    let declared_platforms = declared_platforms(graph).await?.into_iter().collect();
    let rows = graph
        .read(
            &format!(
                "match $s isa sensor, has concept-id $sc; {} \
                 fetch {{ \"concept_id\": $sc, \"title\": $s.title, \
                         \"kind\": $s.sensor-kind, \"platforms\": [ $s.platform ], \
                         \"log_sources\": [ $s.log-source-name ], \
                         \"components\": [ $s.covered-component-name ] }};",
                live("s")
            ),
            &[],
            &[],
        )
        .await?;
    let mut sensors = rows
        .iter()
        .map(sensor_row)
        .collect::<Result<Vec<_>, _>>()
        .map_err(DetectError::Malformed)?;
    sensors.sort_by(|a, b| a.concept_id.cmp(&b.concept_id));
    Ok(Sensors {
        declared_platforms,
        sensors,
        stale_components: stale_sensor_components(graph).await?,
    })
}

/// A sensor read's row, its lists sorted.
fn sensor_row(row: &Value) -> Result<SensorRow, String> {
    let sorted = |field| {
        strings(row, field).map(|mut v| {
            v.sort();
            v
        })
    };
    Ok(SensorRow {
        concept_id: row_str(row, "concept_id")?,
        title: row_str(row, "title")?,
        kind: opt_str(row, "kind"),
        platforms: sorted("platforms")?,
        log_sources: sorted("log_sources")?,
        fallback_components: sorted("components")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::testing::ScriptedReader;
    use serde_json::json;

    #[tokio::test]
    async fn sensors_lists_live_sensors_sorted() {
        let graph = ScriptedReader::new(vec![
            vec![
                json!({ "platform": "Windows" }),
                json!({ "platform": "Linux" }),
            ],
            vec![
                json!({ "concept_id": "s/sensor/z", "title": "z", "kind": null,
                        "platforms": ["Windows"], "log_sources": ["B", "A"],
                        "components": [] }),
                json!({ "concept_id": "s/sensor/a", "title": "a", "kind": "edr",
                        "platforms": ["Windows", "Linux"], "log_sources": [],
                        "components": ["Process Creation", "File Creation"] }),
            ],
            vec![],
        ]);
        let s = sensors(&graph).await.expect("sensors");
        assert_eq!(s.declared_platforms, ["Linux", "Windows"]);
        assert_eq!(
            s.sensors,
            [
                SensorRow {
                    concept_id: "s/sensor/a".into(),
                    title: "a".into(),
                    kind: Some("edr".into()),
                    platforms: vec!["Linux".into(), "Windows".into()],
                    log_sources: vec![],
                    fallback_components: vec!["File Creation".into(), "Process Creation".into()],
                },
                SensorRow {
                    concept_id: "s/sensor/z".into(),
                    title: "z".into(),
                    kind: None,
                    platforms: vec!["Windows".into()],
                    log_sources: vec!["A".into(), "B".into()],
                    fallback_components: vec![],
                },
            ]
        );
        assert!(s.stale_components.is_empty());
    }

    #[tokio::test]
    async fn no_sensor_file_is_empty_not_an_error() {
        let graph = ScriptedReader::new(vec![vec![], vec![], vec![]]);
        let s = sensors(&graph).await.expect("sensors");
        assert!(s.declared_platforms.is_empty());
        assert!(s.sensors.is_empty());
        assert!(s.stale_components.is_empty());
    }

    #[tokio::test]
    async fn a_sensor_without_a_title_is_malformed() {
        let graph = ScriptedReader::new(vec![
            vec![],
            vec![
                json!({ "concept_id": "s/sensor/a", "title": null, "kind": null,
                         "platforms": [], "log_sources": [], "components": [] }),
            ],
        ]);
        assert!(matches!(
            sensors(&graph).await,
            Err(DetectError::Malformed(_))
        ));
    }
}
