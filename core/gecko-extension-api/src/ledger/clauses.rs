//! The match clauses that say what holds, what held and which edges are in force, for every
//! query that reads the ledger's graph.
//!
//! A clause reads its instants from query parameters whose names the caller passes, without
//! the `$`. Its own variables end in the caller's `tag`, so each use in one query needs its
//! own.

/// The clause requiring edge `var` to be in force, by all that is recorded now.
pub fn in_force(var: &str) -> String {
    format!("not {{ withdrawal (withdrawn: {var}); }};")
}

/// The clause requiring edge `var` to be in force at the recorded time in parameter
/// `recorded`.
pub fn in_force_at(var: &str, tag: &str, recorded: &str) -> String {
    format!(
        "{var} has created-at $fe{tag}; $fe{tag} <= ${recorded};
    not {{ $fw{tag} links (withdrawn: {var});
          not {{ $fw{tag} has created-at $fd{tag}; $fd{tag} > ${recorded}; }}; }};"
    )
}

/// The clause requiring belief `var` to hold at the world time in parameter `valid`, by all
/// that is recorded now.
///
/// It does not look at when the belief was recorded: a run's own time can be earlier than
/// the stamps of its writes, which it must still see.
pub fn holds(var: &str, tag: &str, valid: &str) -> String {
    format!(
        "not {{ {var} has valid-from $hf{tag}; $hf{tag} > ${valid}; }};
  {}",
        not_over(var, tag, valid)
    )
}

/// The clause requiring that belief `var` holds at the world time in parameter `valid` or may
/// hold later: [`holds`] without its start.
pub fn not_over(var: &str, tag: &str, valid: &str) -> String {
    format!(
        "not {{ {var} has valid-to $ht{tag}; $ht{tag} <= ${valid}; }};
  not {{ $he{tag} links (ended: {var});
        not {{ $hw{tag} links (withdrawn: $he{tag}); }};
        not {{ $he{tag} has effective-at $hx{tag}; ${valid} < $hx{tag}; }}; }};
  "
    )
}

/// The clause requiring that belief `var` held at the world time in parameter `valid`, by
/// what was recorded up to parameter `recorded`.
///
/// Every cut but the first is negated, and the two relations are matched by role alone,
/// because a scan of all beliefs is a third cheaper that way. It means the same: each
/// attribute cut is present exactly once, and each role belongs to one relation, since the
/// ledger refuses an extension schema that declares either role again.
pub fn held(var: &str, tag: &str, valid: &str, recorded: &str) -> String {
    format!(
        "{var} has created-at $hb{tag}; $hb{tag} <= ${recorded};
  not {{ {var} has valid-from $hf{tag}; $hf{tag} > ${valid}; }};
  not {{ {var} has valid-to $ht{tag}; $ht{tag} <= ${valid}; }};
  not {{ $he{tag} links (ended: {var});
        not {{ $he{tag} has created-at $hc{tag}; $hc{tag} > ${recorded}; }};
        not {{ $hw{tag} links (withdrawn: $he{tag});
              not {{ $hw{tag} has created-at $hd{tag}; $hd{tag} > ${recorded}; }}; }};
        not {{ $he{tag} has effective-at $hx{tag}; ${valid} < $hx{tag}; }}; }};
  "
    )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    /// catches: a clause that binds a variable without its tag, which a second use in one
    /// query would share, or that reads a parameter by a name the caller did not give.
    #[test]
    fn a_clause_names_only_what_its_caller_gave_or_tagged() {
        let clauses = [
            (in_force("$b"), vec!["b"]),
            (in_force_at("$b", "_tag", "rec"), vec!["b", "rec"]),
            (holds("$b", "_tag", "val"), vec!["b", "val"]),
            (not_over("$b", "_tag", "val"), vec!["b", "val"]),
            (held("$b", "_tag", "val", "rec"), vec!["b", "rec", "val"]),
        ];
        for (clause, given) in clauses {
            let untagged: BTreeSet<&str> = clause
                .split('$')
                .skip(1)
                .filter_map(|rest| {
                    rest.split(|c: char| !c.is_alphanumeric() && c != '_')
                        .next()
                })
                .filter(|name| !name.ends_with("_tag"))
                .collect();
            assert_eq!(untagged, given.into_iter().collect(), "{clause}");
        }
    }
}
