//! Schema migrations that bring an earlier cyber schema forward: removing the
//! detection types ATT&CK no longer models, replacing changed `@doc`s, and
//! deleting the relations missing a player the schema requires.

use gecko_extension_api::{SchemaMigration, before};

/// Every cyber schema migration, oldest first.
///
/// The first seven remove `evidence-of`, `requires-evidence`, `sensor-coverage` and
/// `blinded-detections`, in the order a schema transaction accepts: instances, the
/// function, then the relations (undefining a relation drops its roles and every
/// `plays` of them). The next three each drop one changed `@doc`, which the shipped
/// `define` then reinstalls with its current text. A subtype's `@doc` sits on its
/// `sub` declaration, which `redefine` cannot address (`[REX15]`), so these
/// migrations `undefine` the annotation instead. `cyber-object`'s `@doc` sits on
/// `sub concept`, and the belief-edge registry refuses any migration naming a core
/// type, so that `@doc` is left as first shipped. The last nine delete each
/// STIX and detection-model relation's rows that lack a player for a role the
/// schema requires. The belief edges `technique-detection` and `alert-disposition`
/// have no cleanup: no GECKO write leaves one without a player.
pub static CYBER_MIGRATIONS: [SchemaMigration; 19] = [
    before(
        "cyber/delete-evidence-of-instances",
        "relation evidence-of",
        "match $r isa evidence-of; delete $r;",
    ),
    before(
        "cyber/delete-requires-evidence-instances",
        "relation requires-evidence",
        "match $r isa requires-evidence; delete $r;",
    ),
    before(
        "cyber/delete-sensor-coverage-instances",
        "relation sensor-coverage",
        "match $r isa sensor-coverage; delete $r;",
    ),
    before(
        "cyber/undefine-blinded-detections",
        "fun blinded-detections",
        "undefine fun blinded-detections;",
    ),
    before(
        "cyber/undefine-evidence-of",
        "relation evidence-of",
        "undefine evidence-of;",
    ),
    before(
        "cyber/undefine-requires-evidence",
        "relation requires-evidence",
        "undefine requires-evidence;",
    ),
    before(
        "cyber/undefine-sensor-coverage",
        "relation sensor-coverage",
        "undefine sensor-coverage;",
    ),
    before(
        "cyber/data-source-reference-doc",
        "@doc(\"An ATT&CK data source: a category of telemetry (e.g. Process, Network Traffic) from which technique detection can draw evidence.\")",
        "undefine @doc from data-source sub cyber-object;",
    ),
    before(
        "cyber/data-component-analytic-doc",
        "@doc(\"An ATT&CK data component: a specific facet of a data source (e.g. Process Creation) that a technique's detection requires as evidence.\")",
        "undefine @doc from data-component sub cyber-object;",
    ),
    before(
        "cyber/sensor-file-doc",
        "@doc(\"A deployed telemetry sensor whose coverage of data sources and components determines what detection evidence is available.\")",
        "undefine @doc from sensor sub cyber-object;",
    ),
    // One cleanup per relation whose roles the shipped schema requires: each
    // deletes the rows missing a required player, so the `@card(1)` the shipped
    // `define` adds commits. Each runs while the role still prints without a card.
    before(
        "cyber/indicates-required-roles",
        "relates indicator-source @doc(\"The indicator doing the signalling.\")",
        "match $r isa indicates; { not { $r links (indicator-source: $p0); }; } or { not { $r links (indicated: $p1); }; }; delete $r;",
    ),
    before(
        "cyber/uses-required-roles",
        "relates used @doc(\"The technique, malware, or tool being used.\")",
        "match $r isa uses; { not { $r links (user: $p0); }; } or { not { $r links (used: $p1); }; }; delete $r;",
    ),
    before(
        "cyber/attributed-to-required-roles",
        "relates actor @doc(\"The actor the activity is attributed to.\")",
        "match $r isa attributed-to; { not { $r links (attributee: $p0); }; } or { not { $r links (actor: $p1); }; }; delete $r;",
    ),
    before(
        "cyber/targets-required-roles",
        "relates threat-source @doc(\"The adversary object doing the targeting.\")",
        "match $r isa targets; { not { $r links (threat-source: $p0); }; } or { not { $r links (target: $p1); }; }; delete $r;",
    ),
    before(
        "cyber/mitigates-required-roles",
        "relates mitigation @doc(\"The course-of-action providing the mitigation.\")",
        "match $r isa mitigates; { not { $r links (mitigation: $p0); }; } or { not { $r links (mitigated: $p1); }; }; delete $r;",
    ),
    before(
        "cyber/observed-as-required-roles",
        "relates pattern-indicator @doc(\"The indicator whose pattern was observed.\")",
        "match $r isa observed-as; { not { $r links (pattern-indicator: $p0); }; } or { not { $r links (observable-value: $p1); }; }; delete $r;",
    ),
    before(
        "cyber/strategy-detects-required-roles",
        "relates technique @doc(\"The technique the strategy detects.\")",
        "match $r isa strategy-detects; { not { $r links (strategy: $p0); }; } or { not { $r links (technique: $p1); }; }; delete $r;",
    ),
    before(
        "cyber/strategy-analytic-required-roles",
        "relates analytic @doc(\"The analytic carrying out the strategy.\")",
        "match $r isa strategy-analytic; { not { $r links (strategy: $p0); }; } or { not { $r links (analytic: $p1); }; }; delete $r;",
    ),
    before(
        "cyber/analytic-requirement-required-roles",
        "relates component @doc(\"The data component the log source provides to the analytic.\")",
        "match $r isa analytic-requirement; { not { $r links (analytic: $p0); }; } or { not { $r links (component: $p1); }; }; delete $r;",
    ),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrations_lead_to_the_shipped_schema() {
        // Each type removal precedes its `undefine`, each cleanup deletes only rows
        // missing a role the shipped schema requires, and each `undefine @doc` clears
        // text the shipped `define` replaces.
        let shipped = crate::CyberGecko::new();
        let schema = gecko_extension_api::GeckoExtension::schema(&shipped);
        gecko_extension_api::migration::check_migrations(&CYBER_MIGRATIONS, schema).unwrap_or_else(
            |e| panic!("a cyber migration is out of step with the shipped schema: {e}"),
        );
    }
}
