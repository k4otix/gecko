//! Playbook discovery: the concepts `run` accepts, listed a page at a time or
//! opened one by one with their body.

/// A TypeQL `like` pattern matching a `code-block` with at least one character
/// that `str::trim` keeps: what makes a stored program runnable.
#[doc(hidden)]
pub const NON_BLANK: &str = r#""\\S""#;
