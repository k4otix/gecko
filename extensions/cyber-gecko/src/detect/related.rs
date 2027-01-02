//! Which live techniques are related: a technique's parent and its sub-techniques, by ATT&CK's
//! own links. Two sub-techniques of one parent are not, since use of one says little of the other.

use std::collections::{BTreeMap, HashMap};

use gecko_extension_api::GraphReader;

use super::catalog::cut_chars;
use super::matrix::{LiveTechnique, live_sub_techniques, live_techniques};
use super::request::MAX_NAME_CHARS;
use super::{DetectError, Relation};

/// The live techniques, and the live parent of each live sub-technique.
pub(super) struct Family {
    /// By concept id.
    techniques: BTreeMap<String, LiveTechnique>,
    /// By the sub-technique's concept id.
    parents: BTreeMap<String, String>,
    /// The sub-techniques of each parent, by the parent's concept id.
    children: HashMap<String, Vec<String>>,
}

impl Family {
    pub async fn read(graph: &dyn GraphReader) -> Result<Family, DetectError> {
        let (pairs, techniques) =
            tokio::try_join!(live_sub_techniques(graph), live_techniques(graph))?;
        Ok(Family::new(techniques, pairs))
    }

    /// Of `techniques` and the pairs of a sub-technique and its parent, both among them.
    fn new(techniques: Vec<LiveTechnique>, pairs: Vec<(String, String)>) -> Family {
        let techniques = techniques.into_iter().map(|t| (t.concept_id.clone(), t));
        let parents: BTreeMap<String, String> = pairs.into_iter().collect();
        let mut children: HashMap<String, Vec<String>> = HashMap::new();
        for (sub, parent) in &parents {
            children
                .entry(parent.clone())
                .or_default()
                .push(sub.clone());
        }
        Family {
            techniques: techniques.collect(),
            parents,
            children,
        }
    }

    /// Every live technique, by concept id.
    pub fn techniques(&self) -> impl Iterator<Item = &LiveTechnique> {
        self.techniques.values()
    }

    pub fn get(&self, id: &str) -> Option<&LiveTechnique> {
        self.techniques.get(id)
    }

    /// The concept id of the parent of `id`.
    pub fn parent(&self, id: &str) -> Option<&str> {
        self.parents.get(id).map(String::as_str)
    }

    /// The parent and the sub-techniques of the technique `id`: the parent first, then by
    /// ATT&CK id.
    pub fn related(&self, id: &str) -> Vec<(Relation, &LiveTechnique)> {
        let parent = self.parent(id).map(|parent| (Relation::Parent, parent));
        let subs = self
            .children
            .get(id)
            .into_iter()
            .flatten()
            .map(|sub| (Relation::SubTechnique, sub.as_str()));
        let mut related: Vec<(Relation, &LiveTechnique)> = parent
            .into_iter()
            .chain(subs)
            .filter_map(|(relation, id)| Some((relation, self.get(id)?)))
            .collect();
        related.sort_by_key(|(relation, t)| {
            let id = &t.attack_id;
            (*relation, id.is_none(), id, &t.concept_id)
        });
        related
    }
}

/// The name of `technique` as a reply shows it.
pub(super) fn shown_name(technique: &LiveTechnique) -> Option<String> {
    let name = technique.name.as_deref();
    name.map(|n| cut_chars(n, MAX_NAME_CHARS))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    /// catches: a reversed relation, a sibling taken for a relative, or no order.
    #[test]
    fn a_parent_and_its_sub_techniques_are_related() {
        // The concept ids sort against the ATT&CK ids.
        let ids = [("t", "T1"), ("a", "T1.002"), ("b", "T1.001"), ("c", "T2")];
        let techniques = ids.map(|(concept_id, attack_id)| LiveTechnique {
            concept_id: concept_id.into(),
            attack_id: Some(attack_id.into()),
            name: None,
            platforms: BTreeSet::new(),
        });
        let pairs = ["a", "b"].map(|sub| (sub.to_string(), "t".to_string()));
        let family = Family::new(techniques.into(), pairs.into());
        let related = |id| -> Vec<(Relation, &str)> {
            let all = family.related(id).into_iter();
            all.map(|(relation, t)| (relation, t.attack_id.as_deref().unwrap_or_default()))
                .collect()
        };
        assert_eq!(
            related("t"),
            [
                (Relation::SubTechnique, "T1.001"),
                (Relation::SubTechnique, "T1.002")
            ]
        );
        assert_eq!(related("b"), [(Relation::Parent, "T1")]);
        assert_eq!(related("c"), []);
        assert_eq!(related("unknown"), []);
    }
}
