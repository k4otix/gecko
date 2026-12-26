//! S3 capability scopes: the `ext:func` strings a concept grants in its `scopes`
//! frontmatter, each permitting one host call.

use std::fmt;

/// Whether `s` can be one half of a scope: non-empty, with no `:` and no whitespace.
pub fn is_scope_part(s: &str) -> bool {
    !s.is_empty() && !s.chars().any(|c| c == ':' || c.is_whitespace())
}

/// A granted scope: the extension and the function of the one host call it permits.
/// Its halves always pass [`is_scope_part`], so no two calls share a scope.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Scope {
    ext: String,
    func: String,
}

impl Scope {
    /// Splits `ext:func` into its halves without allocating: exactly one `:`, and both
    /// halves passing [`is_scope_part`].
    pub fn parse_parts(s: &str) -> Option<(&str, &str)> {
        let (ext, func) = s.split_once(':')?;
        (is_scope_part(ext) && is_scope_part(func)).then_some((ext, func))
    }

    /// Parses `ext:func` by the rule of [`Scope::parse_parts`].
    pub fn parse(s: &str) -> Option<Scope> {
        Scope::parse_parts(s).map(|(ext, func)| Scope {
            ext: ext.to_string(),
            func: func.to_string(),
        })
    }

    /// The extension half.
    pub fn ext(&self) -> &str {
        &self.ext
    }

    /// The function half.
    pub fn func(&self) -> &str {
        &self.func
    }

    /// Whether this scope permits the host call `func` on extension `ext`.
    pub fn grants(&self, ext: &str, func: &str) -> bool {
        self.ext == ext && self.func == func
    }
}

impl fmt::Display for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.ext, self.func)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(ext: &str, func: &str) -> Scope {
        Scope {
            ext: ext.to_string(),
            func: func.to_string(),
        }
    }

    #[test]
    fn valid_scopes_parse() {
        assert_eq!(Scope::parse("mem:recall"), Some(scope("mem", "recall")));
        assert_eq!(
            Scope::parse("cyber-gecko:detect"),
            Some(scope("cyber-gecko", "detect"))
        );
        assert_eq!(
            Scope::parse("cyber:sync_stix"),
            Some(scope("cyber", "sync_stix"))
        );
    }

    #[test]
    fn malformed_scopes_do_not_parse() {
        for s in [
            "",
            "bare",
            ":f",
            "e:",
            "a:b:c",
            "mem :recall",
            "mem: recall",
            "me m:recall",
            "mem:re\tcall",
            " mem:recall",
            "mem:recall\n",
        ] {
            assert_eq!(Scope::parse(s), None, "{s:?}");
        }
    }

    #[test]
    fn unicode_parts_are_allowed() {
        let s = Scope::parse("mém:recall").expect("a valid scope");
        assert!(s.grants("mém", "recall"));
        assert!(!s.grants("mem", "recall"));
    }

    #[test]
    fn grants_matches_both_halves_only() {
        let s = Scope::parse("a:b").unwrap();
        assert!(s.grants("a", "b"));
        assert!(!s.grants("a", "bc"));
        assert!(!s.grants("ab", ""));
        assert!(!s.grants("a:b", ""));
    }

    #[test]
    fn is_scope_part_rules() {
        assert!(is_scope_part("mem"));
        assert!(is_scope_part("x_y-z"));
        for s in ["", "a:b", "a b", "a\u{00A0}b"] {
            assert!(!is_scope_part(s), "{s:?}");
        }
    }

    #[test]
    fn parse_parts_borrows_the_halves() {
        assert_eq!(Scope::parse_parts("mem:recall"), Some(("mem", "recall")));
        for s in ["", "bare", "a:b:c", "mem: recall"] {
            assert_eq!(Scope::parse_parts(s), None, "{s:?}");
        }
    }

    #[test]
    fn accessors_return_the_halves() {
        let s = Scope::parse("mem:recall").unwrap();
        assert_eq!((s.ext(), s.func()), ("mem", "recall"));
    }

    #[test]
    fn a_scope_displays_as_written() {
        assert_eq!(scope("mem", "recall").to_string(), "mem:recall");
    }
}
