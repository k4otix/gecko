//! # cyber-gecko
//!
//! Cyber threat intelligence extension for the GECKO framework.
//!
//! Provides domain-specific TypeDB schema types (indicators, assets, threat actors)
//! and host-imported functions for security operations (e.g., host isolation).
pub mod detect;
pub mod hunts;
pub mod intel;
pub mod procedures;
#[cfg(test)]
pub(crate) mod prop;
pub mod sensors;
pub mod stix;

use gecko_extension_api::ledger::clauses;
use gecko_extension_api::okf::{OkfBundle, OkfConcept};
use gecko_extension_api::{
    AttrDecl, AttrValueType, BeliefEdgeDecl, DocumentCheck, EdgeScope, EpistemicError,
    GeckoExtension, GraphReader, GraphWrite, HostImportDef, RoleDecl, SyncHook, TypedDocument,
};

/// The cyber-gecko TypeQL schema: cyber entities and relations subtyping the
/// core `concept`, plus the TypeDB functions that back the detect host imports.
const CYBER_SCHEMA: &str = include_str!("../schema/cyber_schema.tql");
const CYBER_FUNCTIONS: &str = include_str!("../schema/cyber_functions.tql");
/// What `cyber_functions.tql` writes where a function needs claim `$b` to hold at `$now`:
/// the ledger's own clause takes its place, so the rule is written once.
const CLAIM_HOLDS: &str = "<holds: $b at $now>";

/// The relations cyber-gecko writes alongside a belief: a detection claim linking
/// detecting logic to an ATT&CK technique, the procedure such a claim names, an analyst
/// verdict on detecting logic, and a hunt's finding on a procedure with its log sources,
/// techniques and hunt.
pub static CYBER_BELIEF_EDGES: [BeliefEdgeDecl; 7] = [
    BeliefEdgeDecl {
        relation: "technique-detection",
        belief_role: "detection-claim",
        roles: &[
            RoleDecl {
                role: "detecting-logic",
                player: "concept",
                key: "concept-id",
            },
            RoleDecl {
                role: "detected-technique",
                player: "attack-pattern",
                key: "attack-id",
            },
        ],
        owned_attrs: &[],
        scope: EdgeScope::EVERYWHERE,
    },
    BeliefEdgeDecl {
        relation: "claim-procedure",
        belief_role: "procedure-claim",
        roles: &[RoleDecl {
            role: "claimed-procedure",
            player: "attack-procedure",
            key: "concept-id",
        }],
        owned_attrs: &[AttrDecl {
            attr: "procedure-hash",
            value: AttrValueType::String,
            required: true,
        }],
        scope: EdgeScope::EVERYWHERE,
    },
    BeliefEdgeDecl {
        relation: "alert-disposition",
        belief_role: "disposition-belief",
        roles: &[RoleDecl {
            role: "dispositioned-logic",
            player: "concept",
            key: "concept-id",
        }],
        owned_attrs: &[AttrDecl {
            attr: "detection-verdict",
            value: AttrValueType::String,
            required: true,
        }],
        scope: EdgeScope::EVERYWHERE,
    },
    BeliefEdgeDecl {
        relation: "procedure-finding",
        belief_role: "finding",
        roles: &[RoleDecl {
            role: "examined-procedure",
            player: "attack-procedure",
            key: "concept-id",
        }],
        owned_attrs: &[
            attr("finding-outcome", AttrValueType::String, true),
            attr("platform", AttrValueType::String, true),
            attr("searched-from", AttrValueType::Datetime, true),
            attr("searched-to", AttrValueType::Datetime, true),
            attr("searched-location", AttrValueType::String, true),
            attr("not-examined", AttrValueType::String, false),
            attr("inconclusive-because", AttrValueType::String, false),
            attr("sensor-check", AttrValueType::String, false),
            attr("procedure-hash", AttrValueType::String, true),
        ],
        scope: EdgeScope::EVERYWHERE,
    },
    BeliefEdgeDecl {
        relation: "finding-source",
        belief_role: "sourced-finding",
        roles: &[],
        owned_attrs: &[
            attr("log-source-name", AttrValueType::String, true),
            attr("log-source-key", AttrValueType::String, true),
        ],
        scope: EdgeScope::EVERYWHERE,
    },
    BeliefEdgeDecl {
        relation: "finding-technique",
        belief_role: "technique-finding",
        roles: &[],
        owned_attrs: &[attr("finding-attack-id", AttrValueType::String, true)],
        scope: EdgeScope::EVERYWHERE,
    },
    BeliefEdgeDecl {
        relation: "finding-hunt",
        belief_role: "hunt-finding",
        roles: &[RoleDecl {
            role: "searching-hunt",
            player: "threat-hunt",
            key: "concept-id",
        }],
        owned_attrs: &[],
        scope: EdgeScope::EVERYWHERE,
    },
];

const fn attr(attr: &'static str, value: AttrValueType, required: bool) -> AttrDecl {
    AttrDecl {
        attr,
        value,
        required,
    }
}

/// Cyber threat intelligence extension.
pub struct CyberGecko {
    schema_string: String,
}

impl CyberGecko {
    pub fn new() -> Self {
        Self {
            schema_string: format!(
                "{CYBER_SCHEMA}\n{}",
                CYBER_FUNCTIONS.replace(CLAIM_HOLDS, &clauses::holds("$b", "b", "now"))
            ),
        }
    }
}

impl Default for CyberGecko {
    fn default() -> Self {
        Self::new()
    }
}

/// Several hooks as the one an extension gives, their writes in order.
struct Hooks(Vec<Box<dyn SyncHook>>);

#[async_trait::async_trait]
impl SyncHook for Hooks {
    async fn writes(&self, graph: &dyn GraphReader) -> Result<Vec<GraphWrite>, EpistemicError> {
        let mut writes = Vec::new();
        for hook in &self.0 {
            writes.extend(hook.writes(graph).await?);
        }
        Ok(writes)
    }
}

/// The entity types that cyber gives OKF documents.
pub const DOCUMENT_TYPES: &[&str] = &[procedures::PROCEDURE_TYPE, hunts::HUNT_TYPE];

/// Construct the cyber-gecko extension as a boxed [`GeckoExtension`], ready for
/// the Assembler to register.
pub fn extension() -> Box<dyn GeckoExtension> {
    Box::new(CyberGecko::new())
}

#[async_trait::async_trait]
impl GeckoExtension for CyberGecko {
    fn name(&self) -> &'static str {
        "cyber-gecko"
    }

    fn schema(&self) -> &str {
        &self.schema_string
    }

    fn belief_edges(&self) -> &[BeliefEdgeDecl] {
        &CYBER_BELIEF_EDGES
    }

    fn document_type(&self, doc: &OkfConcept) -> Result<Option<TypedDocument>, String> {
        match procedures::document_type(doc)? {
            Some(typed) => Ok(Some(typed)),
            None => hunts::document_type(doc),
        }
    }

    async fn check_documents(
        &self,
        bundle: &OkfBundle,
        graph: &dyn GraphReader,
    ) -> Result<DocumentCheck, EpistemicError> {
        let mut found = procedures::check(bundle, graph).await?;
        let of_hunts = hunts::check(bundle, graph).await?;
        found.refusals.extend(of_hunts.refusals);
        found.warnings.extend(of_hunts.warnings);
        Ok(found)
    }

    fn document_hook(&self, bundle: &OkfBundle) -> Option<Box<dyn SyncHook>> {
        let hooks: Vec<_> = [procedures::hook(bundle), hunts::hook(bundle)]
            .into_iter()
            .flatten()
            .collect();
        (!hooks.is_empty()).then(|| Box::new(Hooks(hooks)) as Box<dyn SyncHook>)
    }

    fn host_imports(&self) -> Vec<HostImportDef> {
        vec![
            HostImportDef {
                name: "claim".to_string(),
                description: "Assert a detection claim".to_string(),
            },
            HostImportDef {
                name: "promote_claim".to_string(),
                description: "Revise a current detection claim at a new tier or confidence"
                    .to_string(),
            },
            HostImportDef {
                name: "disposition".to_string(),
                description: "Record an alert disposition".to_string(),
            },
            HostImportDef {
                name: "revise_disposition".to_string(),
                description: "Revise a current alert disposition to a new verdict".to_string(),
            },
            HostImportDef {
                name: "record_finding".to_string(),
                description:
                    "Record what a search for one procedure found, or did not find, on one platform in a stated scope"
                        .to_string(),
            },
            HostImportDef {
                name: "revise_finding".to_string(),
                description:
                    "Correct a current finding about the same search, with everything it says given again"
                        .to_string(),
            },
            HostImportDef {
                name: "coverage_gaps".to_string(),
                description: "List undetected techniques".to_string(),
            },
            HostImportDef {
                name: "blinded".to_string(),
                description: "Report the declared platforms each detection claim is blind on or cannot assess".to_string(),
            },
            HostImportDef {
                name: "recommend_sources".to_string(),
                description: "Recommend the log sources to add, in greedy order, to unblind the most detection claims".to_string(),
            },
            HostImportDef {
                name: "precision".to_string(),
                description: "Calculate detection precision over a window".to_string(),
            },
            HostImportDef {
                name: "procedures".to_string(),
                description:
                    "List the known procedures, ways to perform an ATT&CK technique, with the detection claims on each that the run's actor may see"
                        .to_string(),
            },
            HostImportDef {
                name: "findings".to_string(),
                description:
                    "Read what searches found, for one procedure, technique or hunt, and what has no finding"
                        .to_string(),
            },
            HostImportDef {
                name: "threats".to_string(),
                description:
                    "Find the groups, campaigns and software that a name matches or that use an ATT&CK technique"
                        .to_string(),
            },
            HostImportDef {
                name: "threat".to_string(),
                description:
                    "Read one group, campaign or piece of software with the detection claims, telemetry, procedures and findings held for each of its techniques"
                        .to_string(),
            },
            HostImportDef {
                name: "reports".to_string(),
                description:
                    "List the loaded threat intelligence sources, or find those that name an actor, a CVE id, a hash or another indicator"
                        .to_string(),
            },
            HostImportDef {
                name: "report".to_string(),
                description:
                    "Read one threat intelligence source whole: what it holds and states, who else has each thing, and what is held for each of its techniques"
                        .to_string(),
            },
            HostImportDef {
                name: "flow".to_string(),
                description:
                    "Read the Attack Flow of one threat intelligence source step by step, with where its activity could first be seen here"
                        .to_string(),
            },
        ]
    }

    /// The detect imports need graph reads and the belief-edge write path, which the
    /// plain synchronous `call_import` seam cannot provide. They are dispatched through
    /// the run-time host bridge ([`crate::detect::cyber_extension_callback`])
    /// instead, so reaching this path means the bridge was not wired.
    fn call_import(
        &self,
        name: &str,
        _args: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        Err(format!(
            "cyber-gecko import '{name}' requires the detect host bridge, which is not wired for this run"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shipped_queries_use_current_relation_syntax() {
        use gecko_extension_api::relation_syntax::deprecated_relation_lines;
        for (file, text) in [
            ("schema/cyber_schema.tql", CYBER_SCHEMA),
            ("schema/cyber_functions.tql", CYBER_FUNCTIONS),
            ("src/detect/mod.rs", include_str!("detect/mod.rs")),
            ("src/stix/mod.rs", include_str!("stix/mod.rs")),
            ("src/detect/finding.rs", include_str!("detect/finding.rs")),
            ("src/hunts.rs", include_str!("hunts.rs")),
            ("src/intel/resolve.rs", include_str!("intel/resolve.rs")),
            ("src/intel/write.rs", include_str!("intel/write.rs")),
            ("src/sensors.rs", include_str!("sensors.rs")),
        ] {
            let lines = deprecated_relation_lines(text);
            assert!(
                lines.is_empty(),
                "{file} writes a role list before `isa` at lines {lines:?}; write `rel (roles)`"
            );
        }
    }
}
