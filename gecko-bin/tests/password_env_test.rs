//! `--password` falls back to `GECKO_TYPEDB_PASSWORD`, and help never shows its value.

use std::process::Command;

#[test]
fn help_names_the_variable_but_never_its_value() {
    let out = Command::new(env!("CARGO_BIN_EXE_gecko"))
        .arg("--help")
        .env("GECKO_TYPEDB_PASSWORD", "s3cret-from-env")
        .output()
        .expect("failed to run gecko binary");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains("GECKO_TYPEDB_PASSWORD"), "{stdout}");
    assert!(!stdout.contains("s3cret-from-env"), "{stdout}");
}
