//! Builds the set of belief-edge relations each extension may write, refusing any it does
//! not own.
//!
//! Every check fails closed. A form the position rules cannot prove safe is refused.

use std::collections::{HashMap, HashSet};

use gecko_extension_api::{BeliefEdgeDecl, GeckoExtension};

use super::scan::{Mode, Statement, statements};
use crate::schema::{RESERVED_ROLES, SCHEMA, reserved_role};

/// The abstract root of every item of the ledger. No non-belief role may be played by it, a
/// subtype of it, or a supertype of it or of any of its subtypes.
const MEMORY_ITEM: &str = "memory-item";

/// One extension's schema text and belief-edge declarations, as the registry scans them.
#[derive(Debug, Clone, Copy)]
pub struct ExtensionFragment<'a> {
    pub name: &'a str,
    pub schema: &'a str,
    pub decls: &'a [BeliefEdgeDecl],
}

impl<'a> ExtensionFragment<'a> {
    /// Reads the fragment from a registered extension.
    pub fn of(ext: &'a dyn GeckoExtension) -> Self {
        Self {
            name: ext.name(),
            schema: ext.schema(),
            decls: ext.belief_edges(),
        }
    }

    /// The statements of the schema.
    fn statements(&self) -> Vec<Statement> {
        statements(self.schema)
    }
}

/// Why a set of belief-edge declarations was refused.
#[derive(Debug, thiserror::Error)]
pub enum RegistryError {
    #[error(
        "extension `{extension}` declares belief edge `{relation}` with invalid label {label:?}: labels must match ^[a-z][a-z0-9-]*$"
    )]
    BadLabel {
        extension: String,
        relation: String,
        label: String,
    },
    #[error("extension `{extension}` does not own belief edge `{relation}`: {reason}")]
    NotOwned {
        extension: String,
        relation: String,
        reason: String,
    },
    #[error(
        "extension `{extension}` declares belief edge `{relation}`, which is a subtype of `{supertype}`"
    )]
    SubtypedRelation {
        extension: String,
        relation: String,
        supertype: String,
    },
    #[error(
        "extension `{extension}` declares belief edge `{relation}`, which overrides a role with `relates … as …`"
    )]
    RoleAlias { extension: String, relation: String },
    #[error("belief edge `{relation}` is declared more than once (by extension `{extension}`)")]
    DuplicateRelation { extension: String, relation: String },
    #[error(
        "extension `{extension}` declares belief edge `{relation}` with role `{role}` more than once"
    )]
    DuplicateRole {
        extension: String,
        relation: String,
        role: String,
    },
    #[error(
        "extension `{extension}` declares belief edge `{relation}` with role `{role}` played by `{player}`, which is a memory item, a supertype of one, or a type whose hierarchy cannot be resolved"
    )]
    MemoryItemPlayer {
        extension: String,
        relation: String,
        role: String,
        player: String,
    },
    #[error(
        "extension `{extension}` has a relation with the role `{role}`, which only the ledger's own may have: its reads find what stops a belief by that role"
    )]
    ReservedRole {
        extension: String,
        role: &'static str,
    },
    #[error(
        "extension `{extension}` gives `{label}` a supertype, but the core or ledger schema introduces that type"
    )]
    ReparentedType { extension: String, label: String },
    #[error(
        "extension `{extension}` has an `alias` token in its schema; the belief-edge registry cannot resolve aliased types"
    )]
    AliasUnsupported { extension: String },
    #[error(
        "extension `{extension}` renames a type or role with `label` in its schema; the belief-edge registry resolves types by their declared labels"
    )]
    RenameUnsupported { extension: String },
    #[error("extension `{extension}` {}", modifies_base_detail(.mode, .label))]
    ModifiesBase {
        extension: String,
        mode: &'static str,
        label: String,
    },
    #[error(
        "extension `{extension}` has a `{mode}` statement; an extension schema is a `define` fragment, and a changed type is met by rebuilding the database"
    )]
    NotDefineOnly {
        extension: String,
        mode: &'static str,
    },
}

/// The tail of the `ModifiesBase` message for `mode`.
fn modifies_base_detail(mode: &str, label: &str) -> String {
    match mode {
        "define" => format!(
            "defines a function named like core or ledger function `{label}`; an extension may change only its own schema"
        ),
        _ => format!(
            "{mode}s core or ledger type or function `{label}`; an extension may change only its own schema"
        ),
    }
}

/// The belief-edge relations each extension owns and may write.
#[derive(Debug, Clone, Default)]
pub struct BeliefEdgeRegistry {
    /// Relation label to its owning extension and declaration.
    by_relation: HashMap<String, (String, BeliefEdgeDecl)>,
}

impl BeliefEdgeRegistry {
    /// Validates every extension's schema and declarations against `core_schema`, the
    /// ledger's own schema and each other, and returns the registry, or the first refusal.
    pub fn build(
        core_schema: &str,
        extensions: &[ExtensionFragment],
    ) -> Result<Self, RegistryError> {
        let core = statements(core_schema);
        let ledger = statements(SCHEMA);
        let ext_stmts: Vec<Vec<Statement>> = extensions
            .iter()
            .map(ExtensionFragment::statements)
            .collect();
        let hierarchy =
            Hierarchy::new(core.iter().chain(&ledger).chain(ext_stmts.iter().flatten()));

        let base_types = introduced_labels(core.iter().chain(&ledger));
        let base_fns: HashSet<&str> = core
            .iter()
            .chain(&ledger)
            .filter_map(Statement::introduces_function)
            .collect();
        for (ext, stmts) in extensions.iter().zip(&ext_stmts) {
            // No rule resolves an alias to the type it names, so none is allowed.
            if stmts.iter().any(|s| s.has("alias")) {
                return Err(RegistryError::AliasUnsupported {
                    extension: ext.name.to_owned(),
                });
            }
            // A rename moves a label out from under every rule that resolved it.
            if stmts.iter().any(Statement::renames) {
                return Err(RegistryError::RenameUnsupported {
                    extension: ext.name.to_owned(),
                });
            }
            check_no_base_modification(ext.name, stmts, &base_types, &base_fns)?;
            check_no_reparenting(ext.name, stmts, &base_types)?;
            check_define_only(ext.name, stmts)?;
            check_no_reserved_role(ext, stmts, &hierarchy)?;
        }

        let mut by_relation: HashMap<String, (String, BeliefEdgeDecl)> = HashMap::new();
        for (i, ext) in extensions.iter().enumerate() {
            for decl in ext.decls {
                check_labels(ext.name, decl)?;
                check_shape(ext.name, decl)?;
                if by_relation.contains_key(decl.relation) {
                    return Err(RegistryError::DuplicateRelation {
                        extension: ext.name.to_owned(),
                        relation: decl.relation.to_owned(),
                    });
                }
                let others = [("the core schema", &core), ("the ledger schema", &ledger)]
                    .into_iter()
                    .chain(
                        extensions
                            .iter()
                            .zip(&ext_stmts)
                            .enumerate()
                            .filter(|(j, _)| *j != i)
                            .map(|(_, (e, s))| (e.name, s)),
                    );
                check_ownership(ext.name, decl, &ext_stmts[i], others)?;
                check_players(ext.name, decl, &hierarchy)?;
                by_relation.insert(
                    decl.relation.to_owned(),
                    (ext.name.to_owned(), decl.clone()),
                );
            }
        }
        Ok(Self { by_relation })
    }

    /// The declaration of `relation`, if `extension` owns it.
    pub fn decl(&self, extension: &str, relation: &str) -> Option<&BeliefEdgeDecl> {
        self.by_relation
            .get(relation)
            .filter(|(owner, _)| owner == extension)
            .map(|(_, decl)| decl)
    }

    /// The extension that owns `relation`.
    pub fn owner(&self, relation: &str) -> Option<&str> {
        self.by_relation
            .get(relation)
            .map(|(owner, _)| owner.as_str())
    }

    /// Every declaration of every extension.
    pub(crate) fn decls(&self) -> impl Iterator<Item = &BeliefEdgeDecl> {
        self.by_relation.values().map(|(_, decl)| decl)
    }

    /// Whether `extension` owns any belief-edge relation.
    pub fn declares_any(&self, extension: &str) -> bool {
        self.by_relation
            .values()
            .any(|(owner, _)| owner == extension)
    }
}

/// Whether `label` matches `^[a-z][a-z0-9-]*$`, the form safe to interpolate into query text.
fn valid_label(label: &str) -> bool {
    let mut chars = label.chars();
    chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

fn check_labels(extension: &str, decl: &BeliefEdgeDecl) -> Result<(), RegistryError> {
    let labels = [decl.relation, decl.belief_role]
        .into_iter()
        .chain(decl.roles.iter().flat_map(|r| [r.role, r.player, r.key]))
        .chain(decl.owned_attrs.iter().map(|a| a.attr));
    for label in labels {
        if !valid_label(label) {
            return Err(RegistryError::BadLabel {
                extension: extension.to_owned(),
                relation: decl.relation.to_owned(),
                label: label.to_owned(),
            });
        }
    }
    Ok(())
}

fn check_shape(extension: &str, decl: &BeliefEdgeDecl) -> Result<(), RegistryError> {
    let mut roles = HashSet::new();
    for role in std::iter::once(decl.belief_role).chain(decl.roles.iter().map(|r| r.role)) {
        if !roles.insert(role) {
            return Err(RegistryError::DuplicateRole {
                extension: extension.to_owned(),
                relation: decl.relation.to_owned(),
                role: role.to_owned(),
            });
        }
    }
    Ok(())
}

/// Every label a statement introduces with `[define] entity|relation|attribute <label>`.
fn introduced_labels<'s>(stmts: impl Iterator<Item = &'s Statement>) -> HashSet<&'s str> {
    stmts
        .flat_map(|s| ["entity", "relation", "attribute"].map(|kind| s.introduces(kind)))
        .flatten()
        .collect()
}

/// Refuses an extension statement that defines a function named like one in `base_fns`, and
/// any `undefine` or `redefine` statement that names a type in `base_types` or a function in
/// `base_fns`: an extension may change only its own schema.
fn check_no_base_modification(
    extension: &str,
    stmts: &[Statement],
    base_types: &HashSet<&str>,
    base_fns: &HashSet<&str>,
) -> Result<(), RegistryError> {
    let refuse = |mode: Mode, label: &str| RegistryError::ModifiesBase {
        extension: extension.to_owned(),
        mode: match mode {
            Mode::Define => "define",
            Mode::Redefine => "redefine",
            Mode::Undefine => "undefine",
        },
        label: label.to_owned(),
    };
    for stmt in stmts {
        if let Some(name) = stmt.introduces_function()
            && base_fns.contains(name)
        {
            return Err(refuse(stmt.mode(), name));
        }
        if stmt.mode() != Mode::Define
            && let Some(token) = stmt
                .tokens()
                .find(|t| base_types.contains(t) || base_fns.contains(t))
        {
            return Err(refuse(stmt.mode(), token));
        }
    }
    Ok(())
}

/// Refuses any `undefine` or `redefine` statement left in an extension's schema: a schema
/// is a `define` fragment, and the engine redefines changed functions itself.
fn check_define_only(extension: &str, stmts: &[Statement]) -> Result<(), RegistryError> {
    match stmts
        .iter()
        .map(Statement::mode)
        .find(|m| *m != Mode::Define)
    {
        Some(mode) => Err(RegistryError::NotDefineOnly {
            extension: extension.to_owned(),
            mode: if mode == Mode::Undefine {
                "undefine"
            } else {
                "redefine"
            },
        }),
        None => Ok(()),
    }
}

/// Refuses an extension statement that is about a type in `base_types` and has a `sub`
/// token: the supertypes of core and ledger types are fixed by the schemas that introduce them.
fn check_no_reparenting(
    extension: &str,
    stmts: &[Statement],
    base_types: &HashSet<&str>,
) -> Result<(), RegistryError> {
    for stmt in stmts {
        if let Some(label) = stmt.first_label()
            && base_types.contains(label)
            && stmt.has("sub")
        {
            return Err(RegistryError::ReparentedType {
                extension: extension.to_owned(),
                label: label.to_owned(),
            });
        }
    }
    Ok(())
}

/// Refuses a relation with a role the ledger's reads match by name alone: one the extension
/// declares, or one that a subtype of the ledger's relation inherits.
fn check_no_reserved_role(
    ext: &ExtensionFragment,
    stmts: &[Statement],
    hierarchy: &Hierarchy,
) -> Result<(), RegistryError> {
    let inherited = || {
        stmts
            .iter()
            .filter_map(Statement::first_label)
            .find_map(|label| {
                let above = hierarchy.reachable(label);
                RESERVED_ROLES.into_iter().find(|reserved| {
                    label != reserved.relation && above.contains(reserved.relation)
                })
            })
            .map(|reserved| reserved.role)
    };
    match reserved_role(ext.schema).or_else(inherited) {
        Some(role) => Err(RegistryError::ReservedRole {
            extension: ext.name.to_owned(),
            role,
        }),
        None => Ok(()),
    }
}

/// The declared relation plus every subtype of it the declarer's own fragment defines,
/// directly or through another such subtype.
fn own_closure<'s>(relation: &'s str, own: &'s [Statement]) -> HashSet<&'s str> {
    let mut closure = HashSet::from([relation]);
    loop {
        let before = closure.len();
        for stmt in own {
            if let Some(label) = stmt.first_label()
                && stmt.supertypes().any(|s| closure.contains(s))
            {
                closure.insert(label);
            }
        }
        if closure.len() == before {
            return closure;
        }
    }
}

/// Refuses `decl` unless the declarer alone mentions the relation and its subtypes, and
/// defines the relation once cleanly: no `sub` on it and no `as` alongside it.
fn check_ownership<'s>(
    extension: &str,
    decl: &BeliefEdgeDecl,
    own: &[Statement],
    others: impl Iterator<Item = (&'s str, &'s Vec<Statement>)>,
) -> Result<(), RegistryError> {
    let not_owned = |reason: String| RegistryError::NotOwned {
        extension: extension.to_owned(),
        relation: decl.relation.to_owned(),
        reason,
    };
    let closure = own_closure(decl.relation, own);
    for (name, stmts) in others {
        for stmt in stmts {
            if let Some(label) = closure.iter().find(|l| stmt.has(l)) {
                return Err(not_owned(format!("{name} also mentions `{label}`")));
            }
        }
    }
    for stmt in own {
        if stmt.first_label() == Some(decl.relation) && stmt.has("sub") {
            return Err(RegistryError::SubtypedRelation {
                extension: extension.to_owned(),
                relation: decl.relation.to_owned(),
                supertype: stmt.supertypes().next().unwrap_or("<missing>").to_owned(),
            });
        }
        if stmt.has(decl.relation) && stmt.has("as") {
            return Err(RegistryError::RoleAlias {
                extension: extension.to_owned(),
                relation: decl.relation.to_owned(),
            });
        }
    }
    if !own
        .iter()
        .any(|s| s.introduces("relation") == Some(decl.relation))
    {
        return Err(not_owned(
            "its schema fragment has no `relation` statement for it".to_owned(),
        ));
    }
    Ok(())
}

/// The `sub` links of every scanned fragment, and which labels some statement introduces.
struct Hierarchy<'s> {
    parents: HashMap<&'s str, Vec<&'s str>>,
    /// `memory-item`, every type below it, and every type above any of those.
    memory_lineage: HashSet<&'s str>,
    introduced: HashSet<&'s str>,
    entities: HashSet<&'s str>,
}

impl<'s> Hierarchy<'s> {
    fn new(stmts: impl Iterator<Item = &'s Statement>) -> Self {
        let mut h = Self {
            parents: HashMap::new(),
            memory_lineage: HashSet::new(),
            introduced: HashSet::new(),
            entities: HashSet::new(),
        };
        for stmt in stmts {
            if let Some(label) = stmt.first_label() {
                for parent in stmt.supertypes() {
                    h.parents.entry(label).or_default().push(parent);
                }
            }
            for kind in ["entity", "relation", "attribute"] {
                if let Some(label) = stmt.introduces(kind) {
                    h.introduced.insert(label);
                    if kind == "entity" {
                        h.entities.insert(label);
                    }
                }
            }
        }
        h.memory_lineage = h
            .parents
            .keys()
            .copied()
            .chain([MEMORY_ITEM])
            .map(|label| h.reachable(label))
            .filter(|above| above.contains(MEMORY_ITEM))
            .flatten()
            .collect();
        h
    }

    fn parents_of(&self, label: &str) -> &[&'s str] {
        self.parents.get(label).map_or(&[], Vec::as_slice)
    }

    /// Every label reachable from `from` through `sub` links, `from` included.
    fn reachable(&self, from: &'s str) -> HashSet<&'s str> {
        let mut seen = HashSet::from([from]);
        let mut pending = vec![from];
        while let Some(current) = pending.pop() {
            for &parent in self.parents_of(current) {
                if seen.insert(parent) {
                    pending.push(parent);
                }
            }
        }
        seen
    }

    /// Whether `player` is provably neither a memory item nor a supertype of one. Every
    /// type above it must be introduced, ending in an entity root.
    fn clear_of_memory_items(&self, player: &'s str) -> bool {
        if self.memory_lineage.contains(player) {
            return false;
        }
        self.reachable(player).into_iter().all(|label| {
            if self.parents_of(label).is_empty() {
                self.entities.contains(label)
            } else {
                self.introduced.contains(label)
            }
        })
    }
}

fn check_players(
    extension: &str,
    decl: &BeliefEdgeDecl,
    hierarchy: &Hierarchy,
) -> Result<(), RegistryError> {
    for role in decl.roles {
        if !hierarchy.clear_of_memory_items(role.player) {
            return Err(RegistryError::MemoryItemPlayer {
                extension: extension.to_owned(),
                relation: decl.relation.to_owned(),
                role: role.role.to_owned(),
                player: role.player.to_owned(),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use gecko_extension_api::{EdgeScope, RoleDecl};

    use super::*;

    const CORE: &str = include_str!("../../../gecko-engine/schema/core_schema.tql");

    /// The schema of an extension that declares `x-link`.
    const X_SCHEMA: &str = "define
  relation x-link @doc(\"An alias; relates ended.\"), relates claim, relates subject;
  # redefine belief label idea;
  belief plays x-link:claim;
  concept plays x-link:subject;
";

    const fn link(
        relation: &'static str,
        belief_role: &'static str,
        roles: &'static [RoleDecl],
    ) -> BeliefEdgeDecl {
        BeliefEdgeDecl {
            relation,
            belief_role,
            roles,
            owned_attrs: &[],
            scope: EdgeScope::EVERYWHERE,
        }
    }

    const fn played_by(player: &'static str) -> RoleDecl {
        RoleDecl {
            role: "subject",
            player,
            key: "concept-id",
        }
    }

    const BY_CONCEPT: &[RoleDecl] = &[played_by("concept")];
    const X_LINK: BeliefEdgeDecl = link("x-link", "claim", BY_CONCEPT);

    /// Builds with extension `x`, of [`X_SCHEMA`], `more` and `decls`, beside `y`.
    fn build(
        more: &str,
        decls: &[BeliefEdgeDecl],
        y: &str,
    ) -> Result<BeliefEdgeRegistry, RegistryError> {
        let x = format!("{X_SCHEMA}{more}");
        let fragment = |name, schema, decls| ExtensionFragment {
            name,
            schema,
            decls,
        };
        BeliefEdgeRegistry::build(CORE, &[fragment("x", &x, decls), fragment("y", y, &[])])
    }

    fn assert_refused(
        case: &str,
        built: Result<BeliefEdgeRegistry, RegistryError>,
        words: &[&str],
    ) {
        match built {
            Err(refusal) => {
                let told = refusal.to_string();
                for word in words {
                    assert!(told.contains(word), "{case}: `{told}` lacks `{word}`");
                }
            }
            Ok(_) => panic!("{case}: accepted"),
        }
    }

    /// catches: a refusal of what an extension may do, or a relation given to the wrong
    /// owner.
    #[test]
    fn an_extension_owns_the_relations_it_declares() {
        let registry = build(
            "relation x-sub sub x-link;
             entity x-node sub concept;
             fun x-linked() -> boolean: match $t label x-link; $t relates claim; return check;",
            &[X_LINK],
            "define entity y-node @doc('x-link is another\\'s');",
        )
        .expect("both are accepted");
        assert_eq!(registry.decl("x", "x-link"), Some(&X_LINK));
        assert_eq!(registry.decl("y", "x-link"), None);
        assert_eq!(registry.owner("x-link"), Some("x"));
        assert!(registry.declares_any("x") && !registry.declares_any("y"));
    }

    /// catches: an extension that takes over, extends or hides a relation of the core, the
    /// ledger or another extension.
    #[test]
    fn a_declared_relation_must_be_the_extensions_own() {
        const TWICE: BeliefEdgeDecl = link("x-link", "subject", BY_CONCEPT);
        let of = |relation| link(relation, "claim", BY_CONCEPT);
        // (case, more of x's schema, its declarations, y's schema, words of the refusal)
        type Case<'a> = (
            &'a str,
            &'a str,
            &'a [BeliefEdgeDecl],
            &'a str,
            &'a [&'a str],
        );
        let cases: &[Case] = &[
            (
                "the ledger's",
                "relation derivation, relates claim, relates subject;",
                &[of("derivation")],
                "",
                &["the ledger schema also mentions"],
            ),
            (
                "the core's",
                "relation hierarchy, relates claim, relates subject;",
                &[of("hierarchy")],
                "",
                &["the core schema also mentions"],
            ),
            (
                "in no schema",
                "",
                &[of("x-ghost")],
                "",
                &["no `relation` statement"],
            ),
            (
                "defined by two",
                "",
                &[X_LINK],
                "define relation x-link, relates claim;",
                &["y also mentions"],
            ),
            (
                "another's role on it",
                "",
                &[X_LINK],
                "define # c\rx-link relates extra;",
                &["y also mentions"],
            ),
            (
                "another's player of it",
                "",
                &[X_LINK],
                "define concept plays x-link:subject;",
                &["y also mentions"],
            ),
            (
                "another's subtype of a subtype",
                "relation x-sub sub x-link;",
                &[X_LINK],
                "define relation label sub x-sub;",
                &["y also mentions"],
            ),
            (
                "a subtype",
                "relation x-own@abstract, relates claim; x-own sub derivation;",
                &[of("x-own")],
                "",
                &["subtype of `derivation`"],
            ),
            (
                "a role under another name",
                "relation x-own, relates claim, relates subject as source;",
                &[of("x-own")],
                "",
                &["overrides a role"],
            ),
            (
                "declared twice",
                "",
                &[X_LINK, X_LINK],
                "",
                &["declared more than once"],
            ),
            (
                "one role twice",
                "",
                &[TWICE],
                "",
                &["`subject` more than once"],
            ),
            (
                "a label unsafe in a query",
                "",
                &[of("x-link;")],
                "",
                &["invalid label", "x-link;"],
            ),
        ];
        for (case, more, decls, y, words) in cases {
            assert_refused(case, build(more, decls, y), words);
        }
    }

    /// catches: an extension without any declaration that changes what the core or the
    /// ledger defines, or that makes a second relation read as an ending or a withdrawal.
    #[test]
    fn an_extension_changes_no_schema_but_its_own() {
        for (more, words) in [
            ("undefine belief;", ["undefines", "`belief`"]),
            (
                "redefine belief owns method @card(0..1);",
                ["redefines", "`belief`"],
            ),
            (
                "redefine x-link relates subject @card(1);",
                ["`redefine`", "`define` fragment"],
            ),
            (
                "undefine relation x-link;",
                ["`undefine`", "`define` fragment"],
            ),
            ("belief alias b2;", ["`alias`", "\"x\""]),
            ("redefine ending:ended label done;", ["renames", "label"]),
            ("entity foo; belief sub foo;", ["supertype", "`belief`"]),
            (
                "relation y-link, relates ended;",
                ["the role `ended`", "ledger's own"],
            ),
            (
                "x-link relates withdrawn;",
                ["the role `withdrawn`", "ledger's own"],
            ),
            (
                "relation done sub ending;",
                ["the role `ended`", "ledger's own"],
            ),
            (
                "relation cut sub withdrawal, relates severed as withdrawn;",
                ["the role `withdrawn`", "ledger's own"],
            ),
            (
                "relation late sub mid; relation mid sub ending;",
                ["the role `ended`", "ledger's own"],
            ),
        ] {
            let more = format!("{more}\n");
            let words = words.map(|word| word.trim_matches('"'));
            assert_refused(&more, build(&more, &[], ""), &words);
        }
        let core_function = "define fun f() -> boolean: match $x isa concept; return check;";
        let built = BeliefEdgeRegistry::build(
            &format!("{CORE}\n{core_function}"),
            &[ExtensionFragment {
                name: "x",
                schema: core_function,
                decls: &[],
            }],
        );
        assert_refused("a function", built, &["function `f`"]);
    }

    /// catches: an edge to a memory item, which the reads would take for a link of the
    /// ledger's and show past its visibility.
    #[test]
    fn a_player_is_never_a_memory_item() {
        for (more, player) in [
            ("", "belief"),
            ("", "memory-item"),
            ("", "okf-concept"),
            ("entity note; note sub Mid; entity Mid sub episode;", "note"),
            ("entity check sub observation;", "check"),
            ("entity label@abstract, sub belief;", "label"),
            ("", "ghost"),
            ("entity note sub ghost;", "note"),
        ] {
            let decl = link("x-link", "claim", Box::leak(Box::new([played_by(player)])));
            assert_refused(
                &format!("{player} {more}"),
                build(more, &[decl], ""),
                &["memory item", &format!("`{player}`")],
            );
        }
    }
}
