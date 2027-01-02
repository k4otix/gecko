//! The TypeQL clause that limits a read to the memory items an actor may see.

/// A match clause requiring memory item `var` to be visible to the actor whose id is
/// the `actor_param` query parameter: not privately owned by another actor. Every
/// memory item has one `ownership` with one `agent` owner carrying an `agent-id`, so
/// excluding only `private` items whose owner differs from `actor_param` accepts
/// `team`, `shared`, and the actor's own `private` items while yielding one row per
/// item. It never binds `agent` outside the negation, so an actor with no `agent`
/// node still sees team and shared items. `tag` suffixes the clause's variables, so
/// the clause can appear once per item in one query; `actor_param` names the string
/// parameter (without `$`) holding the actor's id.
pub fn visible_to_actor(var: &str, tag: &str, actor_param: &'static str) -> String {
    format!(
        "not {{ $vo{tag} isa ownership, links (owned: {var}, owner: $va{tag}), has visibility \"private\";
  $va{tag} isa agent, has agent-id $vi{tag}; $vi{tag} != ${actor_param}; }};\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binds_the_named_actor_parameter() {
        let clause = visible_to_actor("$b", "x", "actor");
        assert!(clause.contains("!= $actor;"), "{clause}");
        assert!(!clause.contains("$aid"), "{clause}");
        assert!(!clause.contains(" or "), "{clause}");
    }

    #[test]
    fn never_binds_an_agent_outside_the_negation() {
        let clause = visible_to_actor("$b", "x", "actor");
        assert!(clause.starts_with("not {"), "{clause}");
        let agent = clause.find("isa agent").expect("an agent match");
        let neg = clause.find("not {").expect("a negation");
        assert!(agent > neg, "{clause}");
        assert_eq!(clause.matches("isa agent").count(), 1, "{clause}");
    }
}
