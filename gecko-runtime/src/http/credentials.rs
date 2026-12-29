//! The credentials file: the headers that hold keys, by the origin they may be sent to.

use std::collections::BTreeMap;
use std::path::Path;

use ureq::http::{HeaderName, HeaderValue};

use super::config::header;
use super::origin::Origin;
use crate::private_file::{PrivateFileError, check_private_dir, read_private_file};

/// The credentials file's name in the config directory.
pub(crate) const CREDENTIALS_FILE: &str = "credentials.toml";

/// The longest credentials file read.
const MAX_LEN: u64 = 1024 * 1024;

/// The keys, by origin. The values are marked sensitive, so no `Debug` shows one.
#[derive(Debug, Clone, Default)]
pub(crate) struct Credentials(BTreeMap<Origin, Vec<(HeaderName, HeaderValue)>>);

impl Credentials {
    /// Reads the private file in the config directory `dir`. No file is no credentials; one that is refused or
    /// is not valid is an error, in words that never quote it.
    pub(crate) fn read(dir: &Path) -> Result<Credentials, String> {
        let path = &dir.join(CREDENTIALS_FILE);
        if !dir.exists() {
            return Ok(Credentials::default());
        }
        check_private_dir(dir)
            .map_err(|why| format!("the config directory `{}` is refused: {why}", dir.display()))?;
        let refused = |why: &dyn std::fmt::Display| {
            format!(
                "the credentials file `{}` is refused: {why}",
                path.display()
            )
        };
        match read_private_file(path, MAX_LEN) {
            Ok(None) => Ok(Credentials::default()),
            Ok(Some(bytes)) => {
                let text =
                    std::str::from_utf8(&bytes).map_err(|_| refused(&"it is not UTF-8 text"))?;
                Credentials::parse(text).map_err(|why| refused(&why))
            }
            Err(PrivateFileError::Io(e)) => Err(format!(
                "the credentials file `{}` cannot be read: {e}",
                path.display()
            )),
            Err(e) => Err(refused(&e)),
        }
    }

    /// Reads the text of a credentials file. An error names an entry or a line, never a value:
    /// the parser's own messages quote what they stumble on, which may be a key.
    fn parse(text: &str) -> Result<Credentials, String> {
        let table: toml::Table = toml::from_str(text).map_err(|e: toml::de::Error| {
            let line = e.span().map_or(1, |span| {
                text.as_bytes()[..span.start.min(text.len())]
                    .iter()
                    .filter(|b| **b == b'\n')
                    .count()
                    + 1
            });
            format!("line {line} is not valid TOML")
        })?;
        let mut entries = BTreeMap::new();
        for (name, value) in table {
            let origin = Origin::parse_entry(&name).map_err(|why| format!("`{name}` {why}"))?;
            let toml::Value::Table(headers) = value else {
                return Err(format!("`{name}` is not a table of headers"));
            };
            let mut keys: Vec<(HeaderName, HeaderValue)> = Vec::new();
            for (key, value) in headers {
                let value = value
                    .as_str()
                    .ok_or_else(|| format!("`{name}`: `{key}` is not a string"))?;
                let (header, mut value) =
                    header(&key, value).map_err(|why| format!("`{name}`: `{key}` {why}"))?;
                if keys.iter().any(|(known, _)| *known == header) {
                    return Err(format!("`{name}` gives `{header}` twice"));
                }
                value.set_sensitive(true);
                keys.push((header, value));
            }
            if entries.insert(origin, keys).is_some() {
                return Err(format!(
                    "`{name}` is another spelling of an entry before it"
                ));
            }
        }
        Ok(Credentials(entries))
    }

    /// The headers to add to a request to `origin`.
    pub(crate) fn for_origin(&self, origin: &Origin) -> &[(HeaderName, HeaderValue)] {
        self.0.get(origin).map_or(&[], Vec::as_slice)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(credentials: &Credentials, entry: &str) -> Vec<(String, String)> {
        credentials
            .for_origin(&Origin::parse_entry(entry).unwrap())
            .iter()
            .map(|(n, v)| (n.to_string(), v.to_str().unwrap().to_string()))
            .collect()
    }

    /// catches: a key sent to another host, another port, or readable over `http`.
    #[test]
    fn a_key_is_for_its_own_origin() {
        let credentials = Credentials::parse(
            "[\"api.example.com\"]\nAuthorization = \"Bearer k1\"\n\
             [\"http://model.lan:8080\"]\nx-key = \"k2\"\n",
        )
        .unwrap();
        let bearer = vec![("authorization".to_string(), "Bearer k1".to_string())];
        assert_eq!(keys(&credentials, "api.example.com"), bearer);
        assert_eq!(keys(&credentials, "https://api.example.com:443"), bearer);
        for other in [
            "http://api.example.com",
            "https://api.example.com:8443",
            "example.com",
            "evil.api.example.com",
            "https://model.lan:8080",
        ] {
            assert_eq!(keys(&credentials, other), vec![], "{other}");
        }
    }

    /// catches: a key in an error, which the log and `gecko doctor` show; a file with a
    /// mistake that is used in part.
    #[test]
    fn a_mistake_is_named_without_the_key() {
        for (text, names) in [
            ("[\"a.com\"]\nx-key = \"SECRET", "line 2"),
            ("SECRET", "line 1"),
            ("\"a.com\" = \"SECRET\"", "`a.com` is not a table"),
            (
                "[\"a.com\"]\nx-key = [\"SECRET\"]",
                "`x-key` is not a string",
            ),
            ("[\"a.com\"]\nx-key = \"SECRET\\n\"", "`x-key`"),
            ("[\"a.com\"]\nhost = \"SECRET\"", "`host`"),
            ("[\"a.com/v1\"]\nx-key = \"SECRET\"", "`a.com/v1`"),
            (
                "[\"a.com\"]\nx-key = \"SECRET\"\nX-Key = \"SECRET\"",
                "`x-key` twice",
            ),
            (
                "[\"a.com\"]\nx-key = \"SECRET\"\n[\"https://a.com\"]\nx-key = \"SECRET\"",
                "another spelling",
            ),
        ] {
            let error = Credentials::parse(text).expect_err(text);
            assert!(error.contains(names), "{text}: {error}");
            assert!(!error.contains("SECRET"), "{text}: {error}");
        }
    }

    /// catches: a key in a debug print.
    #[test]
    fn a_debug_print_hides_the_key() {
        let credentials = Credentials::parse("[\"a.com\"]\nx-key = \"SECRET\"").unwrap();
        assert!(!format!("{credentials:?}").contains("SECRET"));
    }

    /// catches: keys read from a file that others on the computer can read.
    #[cfg(unix)]
    #[test]
    fn a_file_open_to_others_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(CREDENTIALS_FILE);
        assert!(
            Credentials::read(dir.path()).unwrap().0.is_empty(),
            "no file"
        );
        std::fs::write(&path, "[\"a.com\"]\nx-key = \"SECRET\"").unwrap();
        for (mode, used) in [(0o600, true), (0o400, true), (0o640, false), (0o604, false)] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            let read = Credentials::read(dir.path());
            assert_eq!(read.is_ok(), used, "{mode:o}: {read:?}");
        }
    }
}
