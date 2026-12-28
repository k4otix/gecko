//! The `match` guards the concept list and the playbook list share, over `$c` and
//! `$cid`, each testing a value bound through `given`.

/// The guard keeping a concept whose `okf-status` is `$status`; for `stable`, also
/// one with none, since absence means stable.
pub(crate) fn okf_status_guard(status: &str) -> &'static str {
    if status == "stable" {
        "not { $c has okf-status $st; $st != $status; };\n"
    } else {
        "not { not { $c has okf-status $st; $st == $status; }; };\n"
    }
}

/// The guard keeping a concept stale at `$now` (`stale-after <= $now`), or, for
/// `false`, one that is not.
pub(crate) fn stale_guard(stale: bool) -> String {
    let past = "$c has stale-after $sa; $sa <= $now;";
    if stale {
        format!("not {{ not {{ {past} }}; }};\n")
    } else {
        format!("not {{ {past} }};\n")
    }
}

/// The longest text, `q` or a `prefix`, that a list filters by, in chars.
pub const MAX_LIST_FILTER_LEN: usize = 256;

/// The smallest string greater than every string starting with `prefix`, or `None`
/// when `prefix` is only `char::MAX`.
pub(crate) fn prefix_end(prefix: &str) -> Option<String> {
    let mut chars: Vec<char> = prefix.chars().collect();
    while chars.last() == Some(&char::MAX) {
        chars.pop();
    }
    let last = chars.pop()?;
    let next = match last {
        '\u{D7FF}' => '\u{E000}',
        c => char::from_u32(c as u32 + 1)?,
    };
    chars.push(next);
    Some(chars.into_iter().collect())
}

/// The guard keeping a `$cid` starting with `$prefix`, bounded above by
/// `$prefix_end` when the prefix has one.
pub(crate) fn prefix_guard(has_end: bool) -> &'static str {
    if has_end {
        "$cid >= $prefix;\n$cid < $prefix_end;\n"
    } else {
        "$cid >= $prefix;\n"
    }
}

/// The guard keeping a concept whose id, title or description contains `$q`,
/// ignoring case, once however many of them match.
pub(crate) fn text_guard() -> &'static str {
    "not { not { { $cid contains $q; } or { $c has title $qt; $qt contains $q; } \
     or { $c has description $qd; $qd contains $q; }; }; };\n"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_end_is_the_next_string_after_every_extension() {
        assert_eq!(prefix_end("playbooks/").as_deref(), Some("playbooks0"));
        assert_eq!(prefix_end("a").as_deref(), Some("b"));
        assert_eq!(prefix_end("x\u{D7FF}").as_deref(), Some("x\u{E000}"));
        assert_eq!(prefix_end("ab\u{10FFFF}").as_deref(), Some("ac"));
        assert_eq!(prefix_end("\u{10FFFF}\u{10FFFF}"), None);
    }

    #[test]
    fn prefix_guard_omits_the_upper_bound_without_an_end() {
        assert_eq!(prefix_guard(false), "$cid >= $prefix;\n");
        assert!(prefix_guard(true).contains("$cid < $prefix_end;"));
    }

    #[test]
    fn text_guard_binds_q_and_never_uses_like() {
        let g = text_guard();
        assert_eq!(g.matches("contains $q").count(), 3);
        assert!(!g.contains(" like "));
    }
}
