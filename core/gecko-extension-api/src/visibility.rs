//! The TypeQL clause that limits a read to the memory items an actor may see.

/// A match clause requiring memory item `var` to be visible to the actor whose id is
/// the `actor_param` query parameter: an `ownership` of it has visibility `team` or
/// `shared`, or the actor owns it. It never binds the actor's `agent` first, so an
/// actor with no `agent` node still sees team and shared items, and the double
/// negation yields one row per item however many branches hold. `tag` suffixes the
/// clause's variables, so the clause can appear once per item in one query;
/// `actor_param` names the string parameter (without `$`) holding the actor's id.
pub fn visible_to_actor(var: &str, tag: &str, actor_param: &'static str) -> String {
    format!(
        "not {{ not {{
             {{ $vo{tag} isa ownership, links (owned: {var}), has visibility $vv{tag};
               {{ $vv{tag} == \"team\"; }} or {{ $vv{tag} == \"shared\"; }}; }}
             or {{ $vp{tag} isa ownership, links (owned: {var}, owner: $va{tag});
               $va{tag} isa agent, has agent-id $vi{tag}; $vi{tag} == ${actor_param}; }};
           }}; }};\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binds_the_named_actor_parameter() {
        let clause = visible_to_actor("$b", "x", "actor");
        assert!(clause.contains("== $actor;"), "{clause}");
        assert!(!clause.contains("$aid"), "{clause}");
    }

    #[test]
    fn never_binds_an_agent_outside_the_negation() {
        let clause = visible_to_actor("$b", "x", "actor");
        assert!(clause.starts_with("not { not {"), "{clause}");
        let agent = clause.find("isa agent").expect("an agent match");
        let inner = clause[1..].find("not {").expect("an inner not") + 1;
        assert!(agent > inner, "{clause}");
        assert_eq!(clause.matches("isa agent").count(), 1, "{clause}");
    }
}
