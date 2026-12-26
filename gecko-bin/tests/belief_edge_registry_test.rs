// The belief-edge registry accepts every extension `gecko-bin` compiles in, so a
// shipped declaration that the registry would refuse fails here rather than at the
// first `gecko run`.

#[cfg(feature = "cyber")]
#[test]
fn the_registry_accepts_the_shipped_extensions() {
    use gecko_ledger::{BeliefEdgeRegistry, ExtensionFragment};

    let cyber = cyber_gecko::extension();
    let fragments = [ExtensionFragment::of(&*cyber)];
    BeliefEdgeRegistry::build(gecko_engine::db::CORE_SCHEMA, &fragments)
        .expect("the shipped extensions register");
}
