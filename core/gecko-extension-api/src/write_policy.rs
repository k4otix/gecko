//! The write policy a belief writer enforces for the caller it serves.

use crate::{DerivationMethod, Entrenchment, EpistemicError};

/// Which belief writes a caller may make: everything invariant 7 allows, or the
/// narrower set allowed to writes an AI agent causes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WritePolicy {
    /// The host, the CLI or a human UI: invariant 7 alone.
    #[default]
    Unrestricted,
    /// An AI agent: it claims only `llm-synthesis` or `external-tool`, never inherits
    /// a superseded belief's tier, and neither writes nor retracts above `tool-derived`.
    Agent,
}

impl WritePolicy {
    /// Every policy, in declaration order.
    pub const ALL: [WritePolicy; 2] = [Self::Unrestricted, Self::Agent];

    /// The derivation methods an agent may claim: not a human's assertion, and not a
    /// provable or host-run derivation its tool call cannot back.
    pub const AGENT_METHODS: [DerivationMethod; 2] = [
        DerivationMethod::LlmSynthesis,
        DerivationMethod::ExternalTool,
    ];

    /// Whether a belief derived by `method` may be written under this policy.
    pub fn allows_method(self, method: DerivationMethod) -> bool {
        match self {
            Self::Unrestricted => true,
            Self::Agent => Self::AGENT_METHODS.contains(&method),
        }
    }

    /// Refuses a belief derived by `method` that this policy does not allow, with the
    /// one message every write path reports.
    pub fn check_method(self, method: DerivationMethod) -> Result<(), EpistemicError> {
        if self.allows_method(method) {
            return Ok(());
        }
        let allowed: Vec<&str> = Self::AGENT_METHODS
            .iter()
            .map(DerivationMethod::as_str)
            .collect();
        Err(EpistemicError::EntrenchmentViolation(format!(
            "an agent's belief cannot be derived by '{}'; it may claim {}",
            method.as_str(),
            allowed.join(", ")
        )))
    }

    /// The most entrenched tier this policy may write or retract; `None` is no cap.
    pub fn tier_cap(self) -> Option<Entrenchment> {
        match self {
            Self::Unrestricted => None,
            Self::Agent => Some(Entrenchment::ToolDerived),
        }
    }

    /// The stricter of this policy and `other`.
    pub fn tighten(self, other: WritePolicy) -> WritePolicy {
        match (self, other) {
            (Self::Unrestricted, Self::Unrestricted) => Self::Unrestricted,
            (Self::Agent, _) | (_, Self::Agent) => Self::Agent,
        }
    }

    /// The stricter of two tier caps (the less entrenched tier); `None` only when
    /// neither is set.
    pub fn stricter_cap(a: Option<Entrenchment>, b: Option<Entrenchment>) -> Option<Entrenchment> {
        match (a, b) {
            (Some(a), Some(b)) => Some(if b.strength() < a.strength() { b } else { a }),
            (a, None) => a,
            (None, b) => b,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DerivationMethod, Entrenchment};

    #[test]
    fn agent_allows_only_llm_and_external_tool() {
        for m in DerivationMethod::ALL {
            assert!(WritePolicy::Unrestricted.allows_method(m), "{m:?}");
            assert_eq!(
                WritePolicy::Agent.allows_method(m),
                matches!(
                    m,
                    DerivationMethod::LlmSynthesis | DerivationMethod::ExternalTool
                ),
                "{m:?}"
            );
        }
    }

    #[test]
    fn check_method_refuses_only_non_agent_methods_for_agents() {
        for m in DerivationMethod::ALL {
            assert!(WritePolicy::Unrestricted.check_method(m).is_ok(), "{m:?}");
            let checked = WritePolicy::Agent.check_method(m);
            assert_eq!(
                checked.is_ok(),
                WritePolicy::AGENT_METHODS.contains(&m),
                "{m:?}"
            );
            if let Err(e) = checked {
                match e {
                    crate::EpistemicError::EntrenchmentViolation(msg) => {
                        assert!(msg.contains(m.as_str()), "{msg}");
                    }
                    other => panic!("expected EntrenchmentViolation, got {other:?}"),
                }
            }
        }
    }

    #[test]
    fn agent_caps_at_tool_derived() {
        assert_eq!(
            WritePolicy::Agent.tier_cap(),
            Some(Entrenchment::ToolDerived)
        );
        assert_eq!(WritePolicy::Unrestricted.tier_cap(), None);
        assert_eq!(WritePolicy::default(), WritePolicy::Unrestricted);
    }

    #[test]
    fn tighten_never_widens() {
        use WritePolicy::{Agent, Unrestricted};
        assert_eq!(Unrestricted.tighten(Unrestricted), Unrestricted);
        assert_eq!(Unrestricted.tighten(Agent), Agent);
        assert_eq!(Agent.tighten(Unrestricted), Agent);
        assert_eq!(Agent.tighten(Agent), Agent);
    }

    #[test]
    fn stricter_cap_takes_the_weaker_tier() {
        use Entrenchment::{Llm, ToolDerived};
        assert_eq!(
            WritePolicy::stricter_cap(Some(ToolDerived), Some(Llm)),
            Some(Llm)
        );
        assert_eq!(
            WritePolicy::stricter_cap(Some(Llm), Some(ToolDerived)),
            Some(Llm)
        );
        assert_eq!(
            WritePolicy::stricter_cap(None, Some(ToolDerived)),
            Some(ToolDerived)
        );
        assert_eq!(
            WritePolicy::stricter_cap(Some(ToolDerived), None),
            Some(ToolDerived)
        );
        assert_eq!(WritePolicy::stricter_cap(None, None), None);
    }

    #[test]
    fn all_lists_every_policy() {
        assert_eq!(WritePolicy::ALL.len(), 2);
        for p in WritePolicy::ALL {
            // No wildcard: a new policy fails to compile here until `ALL` lists it.
            match p {
                WritePolicy::Unrestricted | WritePolicy::Agent => {}
            }
        }
        assert!(WritePolicy::ALL.contains(&WritePolicy::Unrestricted));
        assert!(WritePolicy::ALL.contains(&WritePolicy::Agent));
    }

    /// `None` and every tier.
    fn caps() -> Vec<Option<Entrenchment>> {
        std::iter::once(None)
            .chain(Entrenchment::ALL.into_iter().map(Some))
            .collect()
    }

    #[test]
    fn tighten_is_a_commutative_idempotent_meet_of_the_caps() {
        for a in WritePolicy::ALL {
            assert_eq!(a.tighten(a), a, "{a:?}");
            for b in WritePolicy::ALL {
                let t = a.tighten(b);
                assert_eq!(t, b.tighten(a), "{a:?} {b:?}");
                assert_eq!(
                    t.tier_cap(),
                    WritePolicy::stricter_cap(a.tier_cap(), b.tier_cap()),
                    "{a:?} {b:?}"
                );
            }
        }
    }

    #[test]
    fn stricter_cap_is_a_commutative_idempotent_meet_with_none_as_identity() {
        for a in caps() {
            assert_eq!(WritePolicy::stricter_cap(a, a), a, "{a:?}");
            assert_eq!(WritePolicy::stricter_cap(a, None), a, "{a:?}");
            assert_eq!(WritePolicy::stricter_cap(None, a), a, "{a:?}");
            for b in caps() {
                let m = WritePolicy::stricter_cap(a, b);
                assert_eq!(m, WritePolicy::stricter_cap(b, a), "{a:?} {b:?}");
                for side in [a, b].into_iter().flatten() {
                    let m = m.expect("a set side keeps the meet set");
                    assert!(m.strength() <= side.strength(), "{a:?} {b:?}");
                }
                assert!(m.is_none() || m == a || m == b, "{a:?} {b:?}");
            }
        }
    }
}
