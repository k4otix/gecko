//! A `serde(with)` adapter writing a schema-mirroring enum as its kebab-case string.
//!
//! The enums keep their own derives; wire DTOs opt into the kebab-case form field by field with
//! `#[serde(with = "gecko_extension_api::kebab")]`, or `kebab::option` for an
//! `Option` field (which also needs `#[serde(default)]`).
//!
//! With the `schema` feature, each such field also takes its JSON Schema from the
//! matching `KebabX` type: `#[schemars(with = "KebabBeliefState")]`, or
//! `Option<KebabBeliefState>` for a `kebab::option` field.

use serde::{Deserialize, Deserializer, Serializer, de::Error};

/// An enum mirroring a schema `@values(...)` set by its kebab-case strings.
pub trait KebabEnum: Sized {
    /// The canonical kebab-case string.
    fn as_str(&self) -> &'static str;
    /// Parses the canonical kebab-case string; `None` on an unknown value.
    fn from_kebab(s: &str) -> Option<Self>;
}

/// Writes `value` as its kebab-case string.
pub fn serialize<T: KebabEnum, S: Serializer>(value: &T, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(value.as_str())
}

/// Reads a kebab-case string, refusing an unknown value by name.
pub fn deserialize<'de, T: KebabEnum, D: Deserializer<'de>>(d: D) -> Result<T, D::Error> {
    let s = String::deserialize(d)?;
    T::from_kebab(&s).ok_or_else(|| D::Error::custom(format!("unknown value `{s}`")))
}

/// The adapter for an `Option` field: `None` is `null`.
pub mod option {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    use super::KebabEnum;

    /// Writes `Some(value)` as its kebab-case string and `None` as `null`.
    pub fn serialize<T: KebabEnum, S: Serializer>(
        value: &Option<T>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(v) => s.serialize_some(v.as_str()),
            None => s.serialize_none(),
        }
    }

    /// Reads a kebab-case string or `null`.
    pub fn deserialize<'de, T: KebabEnum, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Option<T>, D::Error> {
        match Option::<String>::deserialize(d)? {
            Some(s) => T::from_kebab(&s)
                .map(Some)
                .ok_or_else(|| D::Error::custom(format!("unknown value `{s}`"))),
            None => Ok(None),
        }
    }
}

macro_rules! kebab_via_inherent {
    ($($t:ty),+) => {$(
        impl KebabEnum for $t {
            fn as_str(&self) -> &'static str {
                <$t>::as_str(self)
            }
            fn from_kebab(s: &str) -> Option<Self> {
                <$t>::from_str(s)
            }
        }
    )+};
}

kebab_via_inherent!(
    crate::BeliefState,
    crate::Entrenchment,
    crate::Visibility,
    crate::DerivationMethod,
    crate::ledger::Method,
    crate::ledger::Tier,
    crate::ledger::Audience,
    crate::ledger::Undermined,
    crate::ledger::ActorClass,
    crate::ledger::WithdrawnKind,
    crate::ledger::CallOutcome
);

/// Schema-only types: each describes its enum as the kebab-case string it is
/// written as through this adapter.
#[cfg(feature = "schema")]
macro_rules! kebab_schema {
    ($($(#[$meta:meta])* $name:ident => $t:ty),+ $(,)?) => {$(
        $(#[$meta])*
        pub struct $name;

        impl schemars::JsonSchema for $name {
            fn inline_schema() -> bool {
                true
            }

            fn schema_name() -> std::borrow::Cow<'static, str> {
                stringify!($name).into()
            }

            fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
                schemars::json_schema!({
                    "type": "string",
                    "enum": <$t>::ALL.map(|v| v.as_str()),
                })
            }
        }
    )+};
}

#[cfg(feature = "schema")]
kebab_schema!(
    /// The schema of a [`BeliefState`](crate::BeliefState) written as its kebab-case string.
    KebabBeliefState => crate::BeliefState,
    /// The schema of an [`Entrenchment`](crate::Entrenchment) written as its kebab-case string.
    KebabEntrenchment => crate::Entrenchment,
    /// The schema of a [`Visibility`](crate::Visibility) written as its kebab-case string.
    KebabVisibility => crate::Visibility,
    /// The schema of a [`DerivationMethod`](crate::DerivationMethod) written as its
    /// kebab-case string.
    KebabDerivationMethod => crate::DerivationMethod,
    /// The schema of a [`Method`](crate::ledger::Method) written as its kebab-case string.
    KebabMethod => crate::ledger::Method,
    /// The schema of a [`Tier`](crate::ledger::Tier) written as its kebab-case string.
    KebabTier => crate::ledger::Tier,
    /// The schema of an [`Audience`](crate::ledger::Audience) written as its kebab-case string.
    KebabAudience => crate::ledger::Audience,
    /// The schema of an [`Undermined`](crate::ledger::Undermined) written as its kebab-case
    /// string.
    KebabUndermined => crate::ledger::Undermined,
    /// The schema of an [`ActorClass`](crate::ledger::ActorClass) written as its kebab-case
    /// string.
    KebabActorClass => crate::ledger::ActorClass,
    /// The schema of a [`WithdrawnKind`](crate::ledger::WithdrawnKind) written as its
    /// kebab-case string.
    KebabWithdrawnKind => crate::ledger::WithdrawnKind,
    /// The schema of a [`CallOutcome`](crate::ledger::CallOutcome) written as its kebab-case
    /// string.
    KebabCallOutcome => crate::ledger::CallOutcome,
);

#[cfg(test)]
mod tests {
    use serde::{Deserialize, Serialize};
    use serde_json::json;

    use crate::{BeliefState, DerivationMethod, Entrenchment, Visibility};

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Wire {
        #[serde(with = "crate::kebab")]
        entrenchment: Entrenchment,
        #[serde(with = "crate::kebab")]
        state: BeliefState,
        #[serde(with = "crate::kebab")]
        visibility: Visibility,
        #[serde(with = "crate::kebab")]
        method: DerivationMethod,
        #[serde(default, with = "crate::kebab::option")]
        maybe: Option<Entrenchment>,
    }

    #[test]
    fn kebab_adapter_round_trips_every_variant() {
        let wire = Wire {
            entrenchment: Entrenchment::UserStated,
            state: BeliefState::Asserted,
            visibility: Visibility::Team,
            method: DerivationMethod::LlmSynthesis,
            maybe: None,
        };
        let value = serde_json::to_value(&wire).unwrap();
        assert_eq!(
            value,
            json!({
                "entrenchment": "user-stated",
                "state": "asserted",
                "visibility": "team",
                "method": "llm-synthesis",
                "maybe": null,
            })
        );
        assert_eq!(serde_json::from_value::<Wire>(value).unwrap(), wire);

        let some = json!({
            "entrenchment": "llm", "state": "retracted", "visibility": "shared",
            "method": "type-join", "maybe": "tool-derived",
        });
        assert_eq!(
            serde_json::from_value::<Wire>(some).unwrap().maybe,
            Some(Entrenchment::ToolDerived)
        );
        let absent = json!({
            "entrenchment": "llm", "state": "retracted", "visibility": "shared",
            "method": "type-join",
        });
        assert_eq!(serde_json::from_value::<Wire>(absent).unwrap().maybe, None);
    }

    #[test]
    fn an_unknown_kebab_string_is_a_deserialize_error() {
        let bad = json!({
            "entrenchment": "UserStated", "state": "asserted", "visibility": "team",
            "method": "type-join",
        });
        let err = serde_json::from_value::<Wire>(bad).unwrap_err().to_string();
        assert!(err.contains("UserStated"), "{err}");
    }
}
