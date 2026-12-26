//! Extensions with belief edges, small enough to read whole.

use std::sync::Arc;

use gecko_engine::db::CORE_SCHEMA;
use gecko_extension_api::ledger::LedgerEdgeWriter;
use gecko_extension_api::{
    AttrDecl, AttrValueType, BeliefEdge, BeliefEdgeDecl, EdgeScope, GeckoExtension, GraphValue,
    HostImportDef, RoleDecl,
};
use gecko_ledger::{BeliefEdgeRegistry, ExtensionFragment, Ledger};

/// An extension of a schema and declarations alone.
pub struct Extension {
    pub name: &'static str,
    pub schema: &'static str,
    pub decls: &'static [BeliefEdgeDecl],
}

impl GeckoExtension for Extension {
    fn name(&self) -> &str {
        self.name
    }

    fn schema(&self) -> &str {
        self.schema
    }

    fn belief_edges(&self) -> &[BeliefEdgeDecl] {
        self.decls
    }

    fn host_imports(&self) -> Vec<HostImportDef> {
        vec![]
    }
}

const CONCEPT: RoleDecl = RoleDecl {
    role: "about",
    player: "concept",
    key: "concept-id",
};

const fn plain(relation: &'static str) -> BeliefEdgeDecl {
    BeliefEdgeDecl {
        relation,
        belief_role: "claim",
        roles: &[CONCEPT],
        owned_attrs: &[],
        scope: EdgeScope::EVERYWHERE,
    }
}

const fn optional(attr: &'static str, value: AttrValueType) -> AttrDecl {
    AttrDecl {
        attr,
        value,
        required: false,
    }
}

/// Declares `gauge`, with a player besides the concept and an attribute of every type, and
/// `mark`, with neither. Beliefs with a `gauge` are not recalled by default.
pub const PROBE: Extension = Extension {
    name: "probe",
    schema: "define
  entity target, owns target-ref @key, owns target-group, plays gauge:target;
  attribute target-ref, value string;
  attribute target-group, value string;
  relation gauge, relates claim, relates about, relates target,
    owns g-text, owns g-time, owns g-double, owns g-integer, owns g-flag;
  attribute g-text, value string;
  attribute g-time, value datetime;
  attribute g-double, value double;
  attribute g-integer, value integer;
  attribute g-flag, value boolean;
  relation mark, relates claim, relates about;
  belief plays gauge:claim, plays mark:claim;
  concept plays gauge:about, plays mark:about;",
    decls: &[
        BeliefEdgeDecl {
            relation: "gauge",
            belief_role: "claim",
            roles: &[
                CONCEPT,
                RoleDecl {
                    role: "target",
                    player: "target",
                    key: "target-ref",
                },
            ],
            owned_attrs: &[
                AttrDecl {
                    attr: "g-text",
                    value: AttrValueType::String,
                    required: true,
                },
                optional("g-time", AttrValueType::Datetime),
                optional("g-double", AttrValueType::Double),
                optional("g-integer", AttrValueType::Long),
                optional("g-flag", AttrValueType::Boolean),
            ],
            scope: EdgeScope {
                recall: false,
                anomaly_queue: true,
            },
        },
        plain("mark"),
    ],
};

/// Another extension, with an edge `other-mark` of its own.
pub const OTHER: Extension = Extension {
    name: "other",
    schema: "define
  relation other-mark, relates claim, relates about;
  belief plays other-mark:claim;
  concept plays other-mark:about;",
    decls: &[plain("other-mark")],
};

/// Declares two relations alike, so that a belief can carry both, either or none. Each
/// memory store of the tests accepts it.
pub const PAIR: Extension = Extension {
    name: "pair",
    schema: "define
  relation mark, relates claim, relates about;
  relation tick, relates claim, relates about;
  belief plays mark:claim, plays tick:claim;
  concept plays mark:about, plays tick:about;",
    decls: &[plain("mark"), plain("tick")],
};

/// Another version of [`PROBE`]'s declarations, naming a key that several targets share.
pub const GROUPED: Extension = Extension {
    name: "probe",
    schema: PROBE.schema,
    decls: &[BeliefEdgeDecl {
        relation: "gauge",
        belief_role: "claim",
        roles: &[RoleDecl {
            role: "target",
            player: "target",
            key: "target-group",
        }],
        owned_attrs: &[],
        scope: EdgeScope {
            recall: true,
            anomaly_queue: false,
        },
    }],
};

/// An extension whose schema no test applies.
pub const UNAPPLIED: Extension = Extension {
    name: "unapplied",
    schema: "define
  relation ghost, relates claim, relates about;
  belief plays ghost:claim;
  concept plays ghost:about;",
    decls: &[plain("ghost")],
};

pub fn registry(extensions: &[&Extension]) -> BeliefEdgeRegistry {
    let fragments: Vec<_> = extensions
        .iter()
        .map(|extension| ExtensionFragment::of(*extension))
        .collect();
    BeliefEdgeRegistry::build(CORE_SCHEMA, &fragments).expect("the registry accepts them")
}

/// The edge writer of `extension` on `ledger`, which also knows [`OTHER`], or [`PROBE`]
/// when `extension` is [`OTHER`].
pub fn writer(ledger: Ledger, extension: &Extension) -> Arc<dyn LedgerEdgeWriter> {
    let beside = if extension.name == OTHER.name {
        &PROBE
    } else {
        &OTHER
    };
    Arc::new(ledger.with_belief_edges(registry(&[extension, beside])))
        .edge_writer_for(extension.name)
        .expect("the extension declares edges")
}

fn pairs(pairs: &[(&str, GraphValue)]) -> Vec<(String, GraphValue)> {
    pairs
        .iter()
        .map(|(label, value)| (label.to_string(), value.clone()))
        .collect()
}

pub fn edge(
    relation: &str,
    players: &[(&str, GraphValue)],
    attrs: &[(&str, GraphValue)],
) -> BeliefEdge {
    BeliefEdge {
        relation: relation.into(),
        players: pairs(players),
        attrs: pairs(attrs),
    }
}

/// An edge of a relation that links a belief to `concept` alone.
pub fn mark(relation: &str, concept: &str) -> BeliefEdge {
    edge(relation, &[("about", concept.into())], &[])
}

/// A `gauge` on concept `c1` and `target` with `attrs`.
pub fn gauge(target: &str, attrs: &[(&str, GraphValue)]) -> BeliefEdge {
    edge(
        "gauge",
        &[("about", "c1".into()), ("target", target.into())],
        attrs,
    )
}
