//! Opaque run-list cursors. A cursor is the run id a page resumes below, sealed with
//! AES-256-GCM under a key drawn when the runtime first seals one and bound to the
//! database and actor it was read for, so it names no run, works only in this
//! process, and cannot be replayed for another reader or database.

use std::sync::atomic::{AtomicU64, Ordering};

use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};

use crate::error::RuntimeError;

/// The key and nonce counter one runtime seals its cursors with.
pub(crate) struct CursorSeal {
    key: LessSafeKey,
    /// The next nonce; each seal takes one, so no nonce repeats under the key.
    next: AtomicU64,
}

impl CursorSeal {
    /// A seal under a fresh random key.
    pub(crate) fn new() -> Result<CursorSeal, RuntimeError> {
        let mut bytes = [0u8; 32];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| internal("drawing a cursor key failed"))?;
        let key = UnboundKey::new(&AES_256_GCM, &bytes)
            .map_err(|_| internal("building the cursor key failed"))?;
        Ok(CursorSeal {
            key: LessSafeKey::new(key),
            next: AtomicU64::new(0),
        })
    }

    /// `position` sealed for reads of `database` as `actor`, hex-encoded.
    pub(crate) fn seal(
        &self,
        database: &str,
        actor: &str,
        position: &str,
    ) -> Result<String, RuntimeError> {
        let mut nonce = [0u8; NONCE_LEN];
        nonce[4..].copy_from_slice(&self.next.fetch_add(1, Ordering::Relaxed).to_be_bytes());
        let mut sealed = position.as_bytes().to_vec();
        self.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(scope(database, actor)),
                &mut sealed,
            )
            .map_err(|_| internal("sealing a cursor failed"))?;
        let mut token = String::with_capacity(2 * (NONCE_LEN + sealed.len()));
        for b in nonce.iter().chain(&sealed) {
            token.push_str(&format!("{b:02x}"));
        }
        Ok(token)
    }

    /// The position `token` seals for reads of `database` as `actor`, or an invalid
    /// cursor: malformed, altered, sealed for another database or actor, or by
    /// another runtime.
    pub(crate) fn open(
        &self,
        database: &str,
        actor: &str,
        token: &str,
    ) -> Result<String, RuntimeError> {
        let bytes = unhex(token).ok_or_else(invalid)?;
        if bytes.len() <= NONCE_LEN {
            return Err(invalid());
        }
        let (nonce, sealed) = bytes.split_at(NONCE_LEN);
        let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| invalid())?;
        let mut sealed = sealed.to_vec();
        let plain = self
            .key
            .open_in_place(nonce, Aad::from(scope(database, actor)), &mut sealed)
            .map_err(|_| invalid())?;
        String::from_utf8(plain.to_vec()).map_err(|_| invalid())
    }
}

/// The associated data binding a cursor to its database and actor, length-prefixed
/// so no two pairs share it.
fn scope(database: &str, actor: &str) -> Vec<u8> {
    format!("{}:{database}{actor}", database.len()).into_bytes()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

fn invalid() -> RuntimeError {
    RuntimeError::InvalidInput {
        field: "cursor".to_string(),
        message: "cursor is not one this server issued for this database and actor, \
                  or the server restarted since; start again from the first page"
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
            .seal("db", "alice", "01J00000000000000000000000")
            .unwrap();
        assert!(!token.contains("01J0000"), "{token}");
        assert_eq!(
            seal.open("db", "alice", &token).unwrap(),
            "01J00000000000000000000000"
        );
        assert_eq!(field(seal.open("db", "bob", &token).unwrap_err()), "cursor");
        assert_eq!(
            field(seal.open("db2", "alice", &token).unwrap_err()),
            "cursor"
        );
        let other = CursorSeal::new().unwrap();
        assert_eq!(
            field(other.open("db", "alice", &token).unwrap_err()),
            "cursor"
        );
    }

    #[test]
    fn the_same_position_seals_differently_each_time() {
        let seal = CursorSeal::new().unwrap();
        let a = seal.seal("db", "alice", "x").unwrap();
        let b = seal.seal("db", "alice", "x").unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn malformed_tokens_are_invalid_cursors() {
        let seal = CursorSeal::new().unwrap();
        for bad in ["", "z", "abc", "00", &"00".repeat(NONCE_LEN), "é0"] {
            assert_eq!(
                field(seal.open("db", "a", bad).unwrap_err()),
                "cursor",
                "{bad:?}"
            );
        }
    }

    #[test]
    fn the_scope_tells_apart_pairs_that_concatenate_alike() {
        assert_ne!(scope("ab", "c"), scope("a", "bc"));
    }
}
