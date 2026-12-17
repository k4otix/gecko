//! TypeDB's unknown-label error: a query naming a type, role or attribute the
//! database schema lacks.

use gecko_extension_api::EpistemicError;

/// The error codes TypeDB raises for an unknown type label (`INF2`) and an unknown
/// role label (`INF3`).
const CODES: [&str; 2] = ["INF2", "INF3"];

/// Whether a driver error is TypeDB's unknown-label error, by its code, or by the
/// bracketed code in its text when the driver carries none.
pub(crate) fn is_unknown_label(e: &typedb_driver::Error) -> bool {
    is_unknown_label_parts(&e.code(), &e.to_string())
}

/// [`is_unknown_label`] over an error's `code` and `text`: the code decides when
/// there is one, and the text is read only when there is none.
fn is_unknown_label_parts(code: &str, text: &str) -> bool {
    if code.is_empty() {
        CODES.iter().any(|c| text.contains(&format!("[{c}]")))
    } else {
        CODES.contains(&code)
    }
}

/// The line of `text` that carries the unknown-label code, trimmed.
fn coded_line(text: &str) -> Option<&str> {
    text.lines()
        .map(str::trim)
        .find(|line| CODES.iter().any(|c| line.starts_with(&format!("[{c}]"))))
}

/// The label an unknown-label message names: the first single-quoted word of its
/// coded line, or `None` when the message has no such shape.
pub(crate) fn unknown_label_of(text: &str) -> Option<String> {
    let line = coded_line(text)?;
    let (_, rest) = line.split_once('\'')?;
    let (label, _) = rest.split_once('\'')?;
    (!label.is_empty()).then(|| label.to_string())
}

/// The schema mismatch a driver error reports, when it is TypeDB's unknown-label
/// error. `message` is the coded line of the driver's text, or all of it.
pub(crate) fn schema_mismatch(e: &typedb_driver::Error) -> Option<EpistemicError> {
    if !is_unknown_label(e) {
        return None;
    }
    let text = e.to_string();
    Some(EpistemicError::SchemaMismatch {
        label: unknown_label_of(&text),
        message: coded_line(&text).unwrap_or(text.trim()).to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const INF2_SAMPLE: &str = "\n[INF2] Type label 'no-such-type' not found.\nCaused: [QUA1] \
        Type inference error while compiling query annotations.\nCaused: [QEX8] Error analysing \
        query.";
    const INF3_SAMPLE: &str = "\n[INF3] Role label not found 'no-such-role'. If this is an \
        inherited role type, it can only be used via its original declaring relation.";

    #[test]
    fn a_label_is_read_from_the_driver_message() {
        assert_eq!(
            unknown_label_of(INF2_SAMPLE).as_deref(),
            Some("no-such-type")
        );
        assert_eq!(
            unknown_label_of(INF3_SAMPLE).as_deref(),
            Some("no-such-role")
        );
    }

    #[test]
    fn an_unrecognised_message_gives_no_label() {
        assert_eq!(unknown_label_of("[INF2] something else entirely"), None);
        assert_eq!(unknown_label_of("Type label 'x' not found."), None);
        assert_eq!(unknown_label_of(""), None);
    }

    /// The driver's own code decides when it carries one; the text is read only for
    /// an error with no code.
    #[test]
    fn a_coded_error_is_classified_by_its_code_alone() {
        assert!(is_unknown_label_parts("INF2", ""));
        assert!(is_unknown_label_parts("INF3", "anything"));
        assert!(!is_unknown_label_parts(
            "QEX8",
            "[INF2] Type label 'x' not found."
        ));
        assert!(is_unknown_label_parts(
            "",
            "[INF3] Role label not found 'x'."
        ));
        assert!(!is_unknown_label_parts("", "[QEX8] Error analysing query."));
    }

    #[test]
    fn a_driver_error_with_the_inf2_text_is_a_schema_mismatch() {
        let e = typedb_driver::Error::Other("[INF2] something else entirely".into());
        assert!(
            matches!(
                schema_mismatch(&e),
                Some(EpistemicError::SchemaMismatch { label: None, ref message })
                    if message == "[INF2] something else entirely"
            ),
            "{:?}",
            schema_mismatch(&e)
        );
        let e = typedb_driver::Error::Other(INF2_SAMPLE.into());
        assert!(
            matches!(
                schema_mismatch(&e),
                Some(EpistemicError::SchemaMismatch { label: Some(ref l), ref message })
                    if l == "no-such-type" && message == "[INF2] Type label 'no-such-type' not found."
            ),
            "{:?}",
            schema_mismatch(&e)
        );
        assert!(schema_mismatch(&typedb_driver::Error::Other("[QEX1] other".into())).is_none());
    }
}
