//! Opaque list cursors. A cursor is the position a page resumes from, sealed with
//! AES-256-GCM under a key drawn when the runtime first seals one and bound to the
//! domain, database, reader and filters it was read for, so it names no position,
//! works only in this process, and cannot be replayed for another domain, reader,
//! database or filter.

use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};

use crate::error::RuntimeError;
use crate::ops::runs::MAX_RUN_ID_LEN;

/// The AEAD tag's length.
const TAG_LEN: usize = 16;
/// The shortest token a seal produces, in hex characters: a nonce, a position of one
/// byte, and a tag.
const MIN_TOKEN: usize = 2 * (NONCE_LEN + 1 + TAG_LEN);

/// The list a cursor pages through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CursorDomain {
    Runs,
    Timeline,
    Anomalies,
    #[cfg(feature = "cyber")]
    Stix,
}

impl CursorDomain {
    /// The name framed into the associated data.
    pub(crate) fn tag(self) -> &'static str {
        match self {
            CursorDomain::Runs => "runs",
            CursorDomain::Timeline => "timeline",
            CursorDomain::Anomalies => "anomalies",
            #[cfg(feature = "cyber")]
            CursorDomain::Stix => "stix",
        }
    }

    /// The longest position, in bytes, this domain seals.
    pub(crate) fn max_position(self) -> usize {
        match self {
            CursorDomain::Runs => MAX_RUN_ID_LEN,
            CursorDomain::Timeline | CursorDomain::Anomalies => 1024,
            #[cfg(feature = "cyber")]
            CursorDomain::Stix => 2048,
        }
    }

    /// The longest token this domain's seal produces, in hex characters.
    fn max_token(self) -> usize {
        2 * (NONCE_LEN + self.max_position() + TAG_LEN)
    }

    /// Whether a token of `len` hex characters is one this domain's seal can produce.
    pub(crate) fn within_bounds(self, len: usize) -> bool {
        (MIN_TOKEN..=self.max_token()).contains(&len)
    }
}

/// What a cursor is bound to: the list, the database and reader, and the list's
/// filters in a fixed order.
pub(crate) struct CursorScope<'a> {
    pub(crate) domain: CursorDomain,
    pub(crate) database: &'a str,
    pub(crate) reader: &'a str,
    pub(crate) filters: &'a [Option<&'a str>],
}

impl CursorScope<'_> {
    /// The associated data: the domain, database, reader and each filter framed by a
    /// presence tag and a length, so no two scopes share it.
    fn aad(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let fields = [
            Some(self.domain.tag()),
            Some(self.database),
            Some(self.reader),
        ];
        for field in fields.into_iter().chain(self.filters.iter().copied()) {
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

    /// `position` sealed for `scope`, as lowercase hex; a position of no bytes or over
    /// the domain's bound is an error, since `open` would refuse its token. Each seal
    /// draws a random nonce, so a token says nothing about how many came before it.
    pub(crate) fn seal(
        &self,
        scope: &CursorScope<'_>,
        position: &[u8],
    ) -> Result<String, RuntimeError> {
        if position.is_empty() || position.len() > scope.domain.max_position() {
            return Err(internal(
                "a cursor position is outside the sealable lengths",
            ));
        }
        let mut nonce = [0u8; NONCE_LEN];
        self.rng
            .fill(&mut nonce)
            .map_err(|_| internal("drawing a cursor nonce failed"))?;
        let mut sealed = position.to_vec();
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
    ) -> Result<Vec<u8>, RuntimeError> {
        if !scope.domain.within_bounds(token.len()) {
            return Err(invalid_cursor());
        }
        let mut bytes = unhex(token).ok_or_else(invalid_cursor)?;
        let sealed = bytes.split_off(NONCE_LEN);
        let nonce = Nonce::try_assume_unique_for_key(&bytes).map_err(|_| invalid_cursor())?;
        let mut sealed = sealed;
        let plain = self
            .key
            .open_in_place(nonce, Aad::from(scope.aad()), &mut sealed)
            .map_err(|_| invalid_cursor())?;
        Ok(plain.to_vec())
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

pub(crate) fn invalid_cursor() -> RuntimeError {
    RuntimeError::InvalidInput {
        field: "cursor".to_string(),
        message: "cursor is not one this server issued for this route, database, actor \
                  and filters, or the server restarted since; start again from the first \
                  page"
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
            domain: CursorDomain::Runs,
            database,
            reader,
            filters: &[],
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
            .seal(&on("db", "alice"), b"01J00000000000000000000000")
            .unwrap();
        assert!(!token.contains("01J0000"), "{token}");
        assert_eq!(
            seal.open(&on("db", "alice"), &token).unwrap(),
            b"01J00000000000000000000000"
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
        let a = seal.seal(&on("db", "alice"), b"x").unwrap();
        let b = seal.seal(&on("db", "alice"), b"x").unwrap();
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
        let token = seal.seal(&on("db", "alice"), b"run").unwrap();
        assert_eq!(seal.open(&on("db", "alice"), &token).unwrap(), b"run");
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
        let a = seal.seal(&on("db", "alice"), b"x").unwrap();
        let b = seal.seal(&on("db", "alice"), b"x").unwrap();
        assert!(
            !(a.starts_with("00000000") && b.starts_with("00000000")),
            "{a} {b}"
        );
    }

    #[test]
    fn the_scope_tells_apart_fields_that_concatenate_alike() {
        assert_ne!(on("ab", "c").aad(), on("a", "bc").aad());
        let first = CursorScope {
            filters: &[Some("a"), None],
            ..on("db", "r")
        };
        let second = CursorScope {
            filters: &[None, Some("a")],
            ..on("db", "r")
        };
        assert_ne!(first.aad(), second.aad());
    }

    #[test]
    fn a_cursor_opens_only_under_its_filters() {
        let seal = CursorSeal::new().unwrap();
        let tool = CursorScope {
            filters: &[None, Some("tool"), None],
            ..on("db", "alice")
        };
        let token = seal.seal(&tool, b"run").unwrap();
        assert_eq!(seal.open(&tool, &token).unwrap(), b"run");
        let bare = CursorScope {
            filters: &[None, None, None],
            ..on("db", "alice")
        };
        assert_eq!(field(seal.open(&bare, &token).unwrap_err()), "cursor");
        let as_actor = CursorScope {
            filters: &[Some("tool"), None, None],
            ..on("db", "alice")
        };
        assert_eq!(field(seal.open(&as_actor, &token).unwrap_err()), "cursor");
    }

    #[test]
    fn a_cursor_opens_only_in_its_domain() {
        let seal = CursorSeal::new().unwrap();
        let token = seal.seal(&on("db", "alice"), b"x").unwrap();
        let timeline = CursorScope {
            domain: CursorDomain::Timeline,
            ..on("db", "alice")
        };
        assert_eq!(field(seal.open(&timeline, &token).unwrap_err()), "cursor");
    }

    #[test]
    fn filters_are_positional() {
        let seal = CursorSeal::new().unwrap();
        let first = CursorScope {
            filters: &[Some("a"), None],
            ..on("db", "alice")
        };
        let second = CursorScope {
            filters: &[None, Some("a")],
            ..on("db", "alice")
        };
        let token = seal.seal(&first, b"x").unwrap();
        assert_eq!(seal.open(&first, &token).unwrap(), b"x");
        assert_eq!(field(seal.open(&second, &token).unwrap_err()), "cursor");
    }

    #[test]
    fn a_timeline_position_may_exceed_a_run_id() {
        let seal = CursorSeal::new().unwrap();
        let timeline = CursorScope {
            domain: CursorDomain::Timeline,
            ..on("db", "alice")
        };
        let long = vec![b'p'; 900];
        let token = seal.seal(&timeline, &long).unwrap();
        assert_eq!(seal.open(&timeline, &token).unwrap(), long);
    }

    #[test]
    fn token_lengths_are_bounded_per_domain() {
        for domain in [
            CursorDomain::Runs,
            CursorDomain::Timeline,
            CursorDomain::Anomalies,
            #[cfg(feature = "cyber")]
            CursorDomain::Stix,
        ] {
            assert!(!domain.within_bounds(MIN_TOKEN - 1), "{domain:?}");
            assert!(domain.within_bounds(MIN_TOKEN), "{domain:?}");
            assert!(domain.within_bounds(domain.max_token()), "{domain:?}");
            assert!(!domain.within_bounds(domain.max_token() + 1), "{domain:?}");
        }
        assert_eq!(
            CursorDomain::Runs.max_token(),
            2 * (NONCE_LEN + MAX_RUN_ID_LEN + TAG_LEN)
        );
        assert!(CursorDomain::Timeline.max_token() > CursorDomain::Runs.max_token());
        #[cfg(feature = "cyber")]
        {
            assert_eq!(CursorDomain::Stix.tag(), "stix");
            assert_eq!(CursorDomain::Stix.max_position(), 2048);
        }
    }

    #[test]
    fn the_longest_sealable_token_opens_and_a_longer_one_is_out_of_bounds() {
        let seal = CursorSeal::new().unwrap();
        let longest = seal
            .seal(&on("db", "alice"), &vec![b'p'; MAX_RUN_ID_LEN])
            .unwrap();
        assert_eq!(longest.len(), CursorDomain::Runs.max_token());
        assert_eq!(
            seal.open(&on("db", "alice"), &longest).unwrap(),
            vec![b'p'; MAX_RUN_ID_LEN]
        );
        let timeline = CursorScope {
            domain: CursorDomain::Timeline,
            ..on("db", "alice")
        };
        let token = seal.seal(&timeline, &[b'p'; 300]).unwrap();
        assert!(!CursorDomain::Runs.within_bounds(token.len()));
        assert_eq!(
            field(seal.open(&on("db", "alice"), &token).unwrap_err()),
            "cursor"
        );
    }

    #[test]
    fn seal_refuses_an_oversized_position() {
        let seal = CursorSeal::new().unwrap();
        let too_long = vec![b'p'; MAX_RUN_ID_LEN + 1];
        assert!(matches!(
            seal.seal(&on("db", "alice"), &too_long),
            Err(RuntimeError::Internal { .. })
        ));
        let timeline = CursorScope {
            domain: CursorDomain::Timeline,
            ..on("db", "alice")
        };
        assert!(seal.seal(&timeline, &too_long).is_ok());
        assert!(seal.seal(&timeline, &vec![b'p'; 1025]).is_err());
    }
}

#[cfg(test)]
mod prop_tests {
    use super::*;
    use proptest::prelude::*;
    use std::sync::LazyLock;

    static SEAL: LazyLock<CursorSeal> = LazyLock::new(|| CursorSeal::new().unwrap());
    static OTHER: LazyLock<CursorSeal> = LazyLock::new(|| CursorSeal::new().unwrap());

    const DOMAINS: &[CursorDomain] = &[
        CursorDomain::Runs,
        CursorDomain::Timeline,
        CursorDomain::Anomalies,
        #[cfg(feature = "cyber")]
        CursorDomain::Stix,
    ];

    /// A scope's owned parts: domain, database, reader and filters.
    type Parts = (CursorDomain, String, String, Vec<Option<String>>);

    fn short() -> impl Strategy<Value = String> {
        proptest::sample::select(vec!["", "a", "b", "ab", "\u{1}", "a\u{0}b"])
            .prop_map(String::from)
    }

    fn parts() -> impl Strategy<Value = Parts> {
        (
            proptest::sample::select(DOMAINS.to_vec()),
            short(),
            short(),
            proptest::collection::vec(proptest::option::of(short()), 0..=3),
        )
    }

    fn scope(p: &Parts) -> (CursorDomain, &str, &str, Vec<Option<&str>>) {
        (p.0, &p.1, &p.2, p.3.iter().map(|f| f.as_deref()).collect())
    }

    macro_rules! with_scope {
        ($parts:expr, $name:ident, $body:block) => {{
            let (domain, database, reader, filters) = scope($parts);
            let $name = CursorScope {
                domain,
                database,
                reader,
                filters: &filters,
            };
            $body
        }};
    }

    fn position(domain: CursorDomain) -> impl Strategy<Value = Vec<u8>> {
        proptest::collection::vec(any::<u8>(), 1..=domain.max_position())
    }

    proptest! {
        #![proptest_config(crate::prop::prop_config(256))]

        #[test]
        fn aad_is_injective(a in parts(), b in parts()) {
            let same = with_scope!(&a, sa, { with_scope!(&b, sb, { sa.aad() == sb.aad() }) });
            prop_assert_eq!(same, a == b);
        }

        #[test]
        fn seal_then_open_round_trips(
            (parts, pos) in parts().prop_flat_map(|p| { let d = p.0; (Just(p), position(d)) })
        ) {
            with_scope!(&parts, s, {
                let token = SEAL.seal(&s, &pos).unwrap();
                prop_assert_eq!(SEAL.open(&s, &token).unwrap(), pos);
            });
        }

        #[test]
        fn a_changed_token_is_refused(
            (parts, pos) in parts().prop_flat_map(|p| { let d = p.0; (Just(p), position(d)) }),
            at in any::<prop::sample::Index>(),
            change in 0u8..3,
        ) {
            with_scope!(&parts, s, {
                let token = SEAL.seal(&s, &pos).unwrap();
                let mut changed = token.clone().into_bytes();
                match change {
                    0 => {
                        let i = at.index(changed.len());
                        changed[i] = if changed[i] == b'0' { b'1' } else { b'0' };
                    }
                    1 => changed.truncate(at.index(changed.len())),
                    _ => changed.extend_from_slice(b"00"),
                }
                let changed = String::from_utf8(changed).unwrap();
                prop_assert!(SEAL.open(&s, &changed).is_err(), "{} -> {}", token, changed);
            });
        }

        #[test]
        fn a_token_is_bound_to_its_scope_and_key(
            (a, pos) in parts().prop_flat_map(|p| { let d = p.0; (Just(p), position(d)) }),
            b in parts(),
        ) {
            with_scope!(&a, sa, {
                let token = SEAL.seal(&sa, &pos).unwrap();
                prop_assert!(OTHER.open(&sa, &token).is_err());
                if a != b {
                    with_scope!(&b, sb, {
                        prop_assert!(SEAL.open(&sb, &token).is_err());
                    });
                }
            });
        }

        #[test]
        fn seal_refuses_out_of_bounds_positions(parts in parts(), extra in 1usize..=8) {
            with_scope!(&parts, s, {
                prop_assert!(SEAL.seal(&s, &[]).is_err());
                let over = vec![b'p'; s.domain.max_position() + extra];
                prop_assert!(SEAL.seal(&s, &over).is_err());
            });
        }
    }
}
