//! Opaque run-list cursors. A cursor is the run id a page resumes below, sealed with
//! AES-256-GCM under a key drawn when the runtime first seals one and bound to the
//! database, reader and filters it was read for, so it names no run, works only in
//! this process, and cannot be replayed for another reader, database or filter.

use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};

use crate::error::RuntimeError;
use crate::ops::runs::MAX_RUN_ID_LEN;

/// The AEAD tag's length.
const TAG_LEN: usize = 16;
/// The shortest and longest token a seal produces, in hex characters: a nonce, a run id
/// of 1 to [`MAX_RUN_ID_LEN`] bytes, and a tag.
const MIN_TOKEN: usize = 2 * (NONCE_LEN + 1 + TAG_LEN);
const MAX_TOKEN: usize = 2 * (NONCE_LEN + MAX_RUN_ID_LEN + TAG_LEN);

/// What a cursor is bound to: the database and reader of the list, and its filters.
pub(crate) struct CursorScope<'a> {
    pub(crate) database: &'a str,
    pub(crate) reader: &'a str,
    pub(crate) actor: Option<&'a str>,
    pub(crate) kind: Option<&'a str>,
    pub(crate) concept_id: Option<&'a str>,
}

impl CursorScope<'_> {
    /// The associated data: each field framed by a presence tag and a length, so no
    /// two scopes share it.
    fn aad(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for field in [
            Some(self.database),
            Some(self.reader),
            self.actor,
            self.kind,
            self.concept_id,
        ] {
            match field {
                None => out.push(0),
                Some(v) => {
                    out.push(1);
                    out.extend_from_slice(&(v.len() as u64).to_be_bytes());
                    out.extend_from_slice(v.as_bytes());
                }
            }
        }
        out
    }
}

/// The key and randomness one runtime seals its cursors with.
pub(crate) struct CursorSeal {
    key: LessSafeKey,
    rng: SystemRandom,
}

impl CursorSeal {
    /// A seal under a fresh random key.
    pub(crate) fn new() -> Result<CursorSeal, RuntimeError> {
        let rng = SystemRandom::new();
        let mut bytes = [0u8; 32];
        rng.fill(&mut bytes)
            .map_err(|_| internal("drawing a cursor key failed"))?;
        let key = UnboundKey::new(&AES_256_GCM, &bytes)
            .map_err(|_| internal("building the cursor key failed"))?;
        Ok(CursorSeal {
            key: LessSafeKey::new(key),
            rng,
        })
    }

    /// `position` sealed for `scope`, as lowercase hex. Each seal draws a random
    /// nonce, so a token says nothing about how many came before it.
    pub(crate) fn seal(
        &self,
        scope: &CursorScope<'_>,
        position: &str,
    ) -> Result<String, RuntimeError> {
        let mut nonce = [0u8; NONCE_LEN];
        self.rng
            .fill(&mut nonce)
            .map_err(|_| internal("drawing a cursor nonce failed"))?;
        let mut sealed = position.as_bytes().to_vec();
        self.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(scope.aad()),
                &mut sealed,
            )
            .map_err(|_| internal("sealing a cursor failed"))?;
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut token = String::with_capacity(2 * (NONCE_LEN + sealed.len()));
        for &b in nonce.iter().chain(&sealed) {
            token.push(HEX[usize::from(b >> 4)] as char);
            token.push(HEX[usize::from(b & 0x0f)] as char);
        }
        Ok(token)
    }

    /// The position `token` seals for `scope`, or an invalid cursor: of a length no
    /// seal produces, not lowercase hex, altered, sealed for another scope, or by
    /// another runtime. The length is checked before anything is decoded.
    pub(crate) fn open(
        &self,
        scope: &CursorScope<'_>,
        token: &str,
    ) -> Result<String, RuntimeError> {
        if !(MIN_TOKEN..=MAX_TOKEN).contains(&token.len()) {
            return Err(invalid());
        }
        let mut bytes = unhex(token).ok_or_else(invalid)?;
        let sealed = bytes.split_off(NONCE_LEN);
        let nonce = Nonce::try_assume_unique_for_key(&bytes).map_err(|_| invalid())?;
        let mut sealed = sealed;
        let plain = self
            .key
            .open_in_place(nonce, Aad::from(scope.aad()), &mut sealed)
            .map_err(|_| invalid())?;
        String::from_utf8(plain.to_vec()).map_err(|_| invalid())
    }
}

/// `s` as bytes, when it is an even run of lowercase hex digits.
fn unhex(s: &str) -> Option<Vec<u8>> {
    fn nibble(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        }
    }
    let raw = s.as_bytes();
    if !raw.len().is_multiple_of(2) {
        return None;
    }
    raw.chunks(2)
        .map(|pair| Some(nibble(pair[0])? << 4 | nibble(pair[1])?))
        .collect()
}

fn invalid() -> RuntimeError {
    RuntimeError::InvalidInput {
        field: "cursor".to_string(),
        message: "cursor is not one this server issued for this database, actor and \
                  filters, or the server restarted since; start again from the first page"
            .to_string(),
    }
}

fn internal(message: &str) -> RuntimeError {
    RuntimeError::Internal {
        message: message.to_string(),
        source: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn on<'a>(database: &'a str, reader: &'a str) -> CursorScope<'a> {
        CursorScope {
            database,
            reader,
            actor: None,
            kind: None,
            concept_id: None,
        }
    }

    fn field(e: RuntimeError) -> String {
        match e {
            RuntimeError::InvalidInput { field, .. } => field,
            other => panic!("expected InvalidInput, got {other:?}"),
        }
    }

    #[test]
    fn a_sealed_position_opens_only_where_it_was_sealed() {
        let seal = CursorSeal::new().unwrap();
        let token = seal
            .seal(&on("db", "alice"), "01J00000000000000000000000")
            .unwrap();
        assert!(!token.contains("01J0000"), "{token}");
        assert_eq!(
            seal.open(&on("db", "alice"), &token).unwrap(),
            "01J00000000000000000000000"
        );
        assert_eq!(
            field(seal.open(&on("db", "bob"), &token).unwrap_err()),
            "cursor"
        );
        assert_eq!(
            field(seal.open(&on("db2", "alice"), &token).unwrap_err()),
            "cursor"
        );
        let other = CursorSeal::new().unwrap();
        assert_eq!(
            field(other.open(&on("db", "alice"), &token).unwrap_err()),
            "cursor"
        );
    }

    #[test]
    fn the_same_position_seals_differently_each_time() {
        let seal = CursorSeal::new().unwrap();
        let a = seal.seal(&on("db", "alice"), "x").unwrap();
        let b = seal.seal(&on("db", "alice"), "x").unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn malformed_tokens_are_invalid_cursors() {
        let seal = CursorSeal::new().unwrap();
        for bad in ["", "z", "abc", "00", &"00".repeat(NONCE_LEN), "é0"] {
            assert_eq!(
                field(seal.open(&on("db", "a"), bad).unwrap_err()),
                "cursor",
                "{bad:?}"
            );
        }
    }

    #[test]
    fn only_canonical_lowercase_hex_opens() {
        let seal = CursorSeal::new().unwrap();
        let token = seal.seal(&on("db", "alice"), "run").unwrap();
        assert_eq!(seal.open(&on("db", "alice"), &token).unwrap(), "run");
        let upper = token.to_uppercase();
        assert_ne!(upper, token, "the token has a hex letter to raise");
        assert_eq!(
            field(seal.open(&on("db", "alice"), &upper).unwrap_err()),
            "cursor"
        );
        // `+f` decodes to 0x0f under `from_str_radix`; swap it in for a `0f` pair.
        let plus = match token.find("0f") {
            Some(i) if i % 2 == 0 => format!("{}+f{}", &token[..i], &token[i + 2..]),
            _ => format!("+f{}", &token[2..]),
        };
        assert_eq!(
            field(seal.open(&on("db", "alice"), &plus).unwrap_err()),
            "cursor"
        );
    }

    #[test]
    fn a_token_outside_the_sealable_lengths_is_refused() {
        let seal = CursorSeal::new().unwrap();
        for len in [0, 2, 56, 570, 100_000] {
            let bad = "0".repeat(len);
            assert_eq!(
                field(seal.open(&on("db", "a"), &bad).unwrap_err()),
                "cursor",
                "{len}"
            );
        }
    }

    #[test]
    fn the_nonce_is_not_a_visible_counter() {
        let seal = CursorSeal::new().unwrap();
        let a = seal.seal(&on("db", "alice"), "x").unwrap();
        let b = seal.seal(&on("db", "alice"), "x").unwrap();
        assert!(
            !(a.starts_with("00000000") && b.starts_with("00000000")),
            "{a} {b}"
        );
    }

    #[test]
    fn the_scope_tells_apart_fields_that_concatenate_alike() {
        assert_ne!(on("ab", "c").aad(), on("a", "bc").aad());
        let actor = CursorScope {
            actor: Some("a"),
            ..on("db", "r")
        };
        let kind = CursorScope {
            kind: Some("a"),
            ..on("db", "r")
        };
        assert_ne!(actor.aad(), kind.aad());
    }

    #[test]
    fn a_cursor_opens_only_under_its_filters() {
        let seal = CursorSeal::new().unwrap();
        let tool = CursorScope {
            kind: Some("tool"),
            ..on("db", "alice")
        };
        let token = seal.seal(&tool, "run").unwrap();
        assert_eq!(seal.open(&tool, &token).unwrap(), "run");
        assert_eq!(
            field(seal.open(&on("db", "alice"), &token).unwrap_err()),
            "cursor"
        );
        let as_actor = CursorScope {
            actor: Some("tool"),
            ..on("db", "alice")
        };
        assert_eq!(field(seal.open(&as_actor, &token).unwrap_err()), "cursor");
    }
}
