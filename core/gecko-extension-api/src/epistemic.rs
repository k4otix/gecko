//! A recalled chunk, and the derivation methods a confidence rule and a recorded
//! detection name.

use serde::{Deserialize, Serialize};

use crate::ids::MemId;

/// How a belief was derived. Governs the provable/probabilistic grading of
/// invariant 7 and mirrors the schema's `derivation-method @values(...)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum DerivationMethod {
    /// Type-enforced join. **Provable.**
    TypeJoin,
    /// Cardinality constraint. **Provable.**
    Cardinality,
    /// Functional dependency. **Provable.**
    FunctionalDependency,
    /// A persisted TypeDB function. Varies.
    TypeDbFunction,
    /// An external tool result. Varies.
    ExternalTool,
    /// A human assertion. Varies.
    HumanAssertion,
    /// LLM synthesis. **Probabilistic** (confidence < 1.0, cannot supersede
    /// higher-entrenchment beliefs).
    LlmSynthesis,
}

impl DerivationMethod {
    /// The canonical kebab-case string.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::TypeJoin => "type-join",
            Self::Cardinality => "cardinality",
            Self::FunctionalDependency => "functional-dependency",
            Self::TypeDbFunction => "type-db-function",
            Self::ExternalTool => "external-tool",
            Self::HumanAssertion => "human-assertion",
            Self::LlmSynthesis => "llm-synthesis",
        }
    }

    /// Every derivation method, in declaration order.
    pub const ALL: [DerivationMethod; 7] = [
        Self::TypeJoin,
        Self::Cardinality,
        Self::FunctionalDependency,
        Self::TypeDbFunction,
        Self::ExternalTool,
        Self::HumanAssertion,
        Self::LlmSynthesis,
    ];

    /// Parses the canonical kebab-case string. `None` on an unknown value.
    // Intentionally an inherent method, not `std::str::FromStr` (no `Err` type
    // is warranted — unknown values are just `None`).
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|m| m.as_str() == s)
    }

    /// `true` for derivations structurally forbidden from confidence 1.0 —
    /// currently [`LlmSynthesis`](Self::LlmSynthesis).
    pub fn probabilistic(&self) -> bool {
        matches!(self, Self::LlmSynthesis)
    }
}

/// A unit of recalled context.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Chunk {
    /// The source memory node.
    pub id: MemId,
    /// The recalled text.
    pub text: String,
    /// Retrieval similarity score (episodic provenance, never a derivation); 0 without one.
    pub score: f32,
    /// The identifiers of the recall's text that this text contains, as the recall wrote them.
    pub matched_identifiers: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derivation_method_roundtrips_all_seven() {
        let all = [
            DerivationMethod::TypeJoin,
            DerivationMethod::Cardinality,
            DerivationMethod::FunctionalDependency,
            DerivationMethod::TypeDbFunction,
            DerivationMethod::ExternalTool,
            DerivationMethod::HumanAssertion,
            DerivationMethod::LlmSynthesis,
        ];
        assert_eq!(all.len(), 7);
        for m in all {
            assert_eq!(DerivationMethod::from_str(m.as_str()), Some(m));
        }
        assert_eq!(DerivationMethod::from_str("no-such-method"), None);
    }

    #[test]
    fn derivation_method_strings_are_kebab_contract() {
        assert_eq!(DerivationMethod::TypeJoin.as_str(), "type-join");
        assert_eq!(
            DerivationMethod::FunctionalDependency.as_str(),
            "functional-dependency"
        );
        assert_eq!(
            DerivationMethod::TypeDbFunction.as_str(),
            "type-db-function"
        );
        assert_eq!(DerivationMethod::LlmSynthesis.as_str(), "llm-synthesis");
    }

    #[test]
    fn probabilistic_classifier_flags_llm_synthesis() {
        assert!(DerivationMethod::LlmSynthesis.probabilistic());
        assert!(!DerivationMethod::TypeJoin.probabilistic());
        assert!(!DerivationMethod::HumanAssertion.probabilistic());
    }
}
