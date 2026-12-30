//! What a playbook asks of a folder, and the one rule for a path in it.

/// The longest path, in bytes. A receipt keeps the path of a file it is about.
pub(crate) const MAX_PATH_LEN: usize = 1024;

/// The parts of `path`, relative to a folder; none for the folder itself. The error says what
/// the text rules out, and nothing about what is there.
pub(crate) fn parts(path: &str) -> Result<Vec<&str>, &'static str> {
    if path.is_empty() {
        return Ok(Vec::new());
    }
    if path.len() > MAX_PATH_LEN {
        return Err("it is over 1,024 bytes");
    }
    if path.contains('\\') || path.contains(char::is_control) {
        return Err("it holds a `\\` or a control character");
    }
    let parts: Vec<&str> = path.split('/').collect();
    if parts.contains(&"") {
        return Err("it starts or ends with `/`, or holds an empty part");
    }
    // `.` and `..` among them.
    if parts.iter().any(|part| part.starts_with('.')) {
        return Err("a part starts with `.`: hidden files are out of reach, and so is `..`");
    }
    Ok(parts)
}
