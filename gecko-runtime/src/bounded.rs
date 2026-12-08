//! Size-capped reads of caller-named files.

use std::io::Read;
use std::path::{Path, PathBuf};

use crate::error::RuntimeError;
use crate::ops::{blocking, read_failure};
use crate::policy::OpenedFile;

/// The most bytes a STIX bundle may hold; Enterprise ATT&CK is about 45 MiB.
pub const MAX_STIX_BYTES: u64 = 128 * 1024 * 1024;
/// The most bytes a sensor file may hold.
pub const MAX_SENSOR_BYTES: u64 = 4 * 1024 * 1024;
/// The most bytes a custom core schema may hold.
pub const MAX_SCHEMA_BYTES: u64 = 4 * 1024 * 1024;

/// The refusal of `field` for holding more than `max` bytes, the cap named in MiB
/// when it is a whole number of them.
fn too_large(field: &str, max: u64) -> RuntimeError {
    const MIB: u64 = 1024 * 1024;
    let limit = if max >= MIB && max.is_multiple_of(MIB) {
        format!("{} MiB", max / MIB)
    } else {
        format!("{max} bytes")
    };
    RuntimeError::InvalidInput {
        field: field.to_string(),
        message: format!("{field} is larger than the {limit} limit"),
    }
}

/// Reads at most `max` bytes of UTF-8 from `reader`. More than `max` bytes is
/// refused as too large, whether or not the bytes read so far are valid UTF-8;
/// invalid UTF-8 within the cap is refused as such. Both refusals name `field`; an
/// I/O failure is `context: err`.
fn read_capped(
    reader: impl Read,
    max: u64,
    field: &str,
    context: &str,
) -> Result<String, RuntimeError> {
    let mut bytes = Vec::new();
    reader
        .take(max.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| RuntimeError::io(context, e))?;
    if bytes.len() as u64 > max {
        return Err(too_large(field, max));
    }
    String::from_utf8(bytes).map_err(|_| RuntimeError::InvalidInput {
        field: field.to_string(),
        message: format!("{field} is not valid UTF-8"),
    })
}

/// Reads `file` as UTF-8 on the calling thread, refusing it before any read when its
/// length is already over `max`.
pub(crate) fn read_bounded_sync(
    file: std::fs::File,
    max: u64,
    field: &str,
    context: &str,
) -> Result<String, RuntimeError> {
    let len = file
        .metadata()
        .map_err(|e| RuntimeError::io(context, e))?
        .len();
    if len > max {
        return Err(too_large(field, max));
    }
    read_capped(file, max, field, context)
}

/// [`read_bounded_sync`] off the async runtime.
pub(crate) async fn read_bounded(
    file: std::fs::File,
    max: u64,
    field: &str,
    context: &str,
) -> Result<String, RuntimeError> {
    let (field, context) = (field.to_string(), context.to_string());
    blocking("bounded read", move || {
        read_bounded_sync(file, max, &field, &context)
    })
    .await?
}

/// A file a sync reads: a path the caller names, or a file already opened under an
/// allowed root.
#[derive(Debug)]
pub enum InputFile {
    /// A path, opened and canonicalized when read.
    Path(PathBuf),
    /// A file [`CheckedFile::open`](crate::policy::CheckedFile::open) opened.
    Opened(OpenedFile),
}

impl From<OpenedFile> for InputFile {
    fn from(file: OpenedFile) -> Self {
        InputFile::Opened(file)
    }
}

impl From<&Path> for InputFile {
    fn from(path: &Path) -> Self {
        InputFile::Path(path.to_path_buf())
    }
}

impl From<&PathBuf> for InputFile {
    fn from(path: &PathBuf) -> Self {
        InputFile::Path(path.clone())
    }
}

impl InputFile {
    /// The path the caller named, or the opened file's canonical path.
    pub fn path(&self) -> &Path {
        match self {
            InputFile::Path(path) => path,
            InputFile::Opened(file) => file.path(),
        }
    }

    /// The file's text, at most `max` bytes, and its canonical path. A path that
    /// cannot be opened is `context: err`, and [`RuntimeError::NotFound`] when it
    /// does not exist.
    pub async fn read(
        self,
        max: u64,
        field: &str,
        context: &str,
    ) -> Result<(String, PathBuf), RuntimeError> {
        match self {
            InputFile::Path(path) => {
                let (field, context) = (field.to_string(), context.to_string());
                blocking("file read", move || {
                    let file = std::fs::File::open(&path)
                        .map_err(|e| read_failure("file", &context, &path, e.kind(), e))?;
                    let canonical = std::fs::canonicalize(&path)
                        .map_err(|e| read_failure("file", &context, &path, e.kind(), e))?;
                    let text = read_bounded_sync(file, max, &field, &context)?;
                    Ok((text, canonical))
                })
                .await?
            }
            InputFile::Opened(opened) => {
                let canonical = opened.path().to_path_buf();
                Ok((
                    read_bounded(opened.into_file(), max, field, context).await?,
                    canonical,
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    const MAX: u64 = 8;

    fn refusal(err: RuntimeError) -> (String, String) {
        match err {
            RuntimeError::InvalidInput { field, message } => (field, message),
            other => panic!("expected InvalidInput, got {other:?}"),
        }
    }

    #[test]
    fn a_cap_is_named_in_mib_or_bytes() {
        assert!(
            too_large("f", 4 * 1024 * 1024)
                .to_string()
                .contains("4 MiB")
        );
        let (_, message) =
            refusal(read_capped(Cursor::new("a".repeat(9)), MAX, "file", "ctx").unwrap_err());
        assert!(message.contains("8 bytes"), "{message}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn an_io_failure_keeps_its_context() {
        let dir = tempfile::tempdir().unwrap();
        let handle = std::fs::File::open(dir.path()).unwrap();
        let err = read_bounded(
            handle,
            1024 * 1024,
            "bundle_path",
            "Failed to read STIX JSON",
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string().starts_with("Failed to read STIX JSON"),
            "{err}"
        );
    }

    #[test]
    fn exactly_max_bytes_is_read() {
        let text = read_capped(Cursor::new("a".repeat(MAX as usize)), MAX, "file", "ctx").unwrap();
        assert_eq!(text.len(), MAX as usize);
    }

    #[test]
    fn one_byte_over_is_invalid_input_naming_the_field() {
        let err = read_capped(
            Cursor::new("a".repeat(MAX as usize + 1)),
            MAX,
            "file",
            "ctx",
        )
        .unwrap_err();
        let (field, message) = refusal(err);
        assert_eq!(field, "file");
        assert!(message.contains("larger than"), "{message}");
    }

    #[test]
    fn multibyte_char_straddling_the_cap_reports_size() {
        // The cut at `MAX + 1` bytes splits the `é`, so decoding before the size check
        // would report invalid UTF-8.
        let input = format!("{}é", "a".repeat(MAX as usize));
        let (_, message) =
            refusal(read_capped(Cursor::new(input), MAX, "file", "ctx").unwrap_err());
        assert!(message.contains("larger than"), "{message}");
    }

    #[test]
    fn invalid_utf8_under_the_cap_is_invalid_input() {
        let (field, message) =
            refusal(read_capped(Cursor::new(vec![0xff, 0xfe]), MAX, "file", "ctx").unwrap_err());
        assert_eq!(field, "file");
        assert!(message.contains("UTF-8"), "{message}");
    }

    #[tokio::test]
    async fn read_bounded_refuses_a_file_over_the_cap() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("big");
        std::fs::write(&path, "a".repeat(MAX as usize + 1)).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let (field, message) = refusal(read_bounded(file, MAX, "file", "ctx").await.unwrap_err());
        assert_eq!(field, "file");
        assert!(message.contains("larger than"), "{message}");
    }

    #[tokio::test]
    async fn a_missing_path_is_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let source = InputFile::from(dir.path().join("absent").as_path());
        let err = source
            .read(MAX, "file", "Failed to read the file")
            .await
            .unwrap_err();
        assert!(matches!(err, RuntimeError::NotFound { .. }), "{err:?}");
    }
}
