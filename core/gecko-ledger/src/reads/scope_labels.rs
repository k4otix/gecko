//! Which extension edges keep a belief out of a read by default.

use std::collections::BTreeSet;

use gecko_extension_api::{EdgeScope, EpistemicError, GraphReader, is_schema_label};

use crate::{Result, edges};

/// The relations whose stored scope `shows` turns down, such as `|scope| scope.recall`.
/// Usually there are none, and a read then needs no clause for them. A relation without a
/// stored scope is in scope everywhere.
///
/// The reads put these labels in their query text, so a stored one that is no schema label is
/// an error: left out, it would let through what it keeps out.
pub(crate) async fn out_of_scope(
    snapshot: &dyn GraphReader,
    shows: impl Fn(EdgeScope) -> bool,
) -> Result<BTreeSet<String>> {
    edges::stored_scopes(snapshot)
        .await?
        .into_iter()
        .filter(|(_, scope)| !shows(*scope))
        .map(|(relation, _)| match is_schema_label(&relation) {
            true => Ok(relation),
            false => Err(EpistemicError::Storage(format!(
                "a scope is stored for `{relation}`, which is no schema label"
            ))),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use async_trait::async_trait;
    use gecko_extension_api::GraphValue;
    use serde_json::{Value, json};

    use super::*;

    /// A graph that stores one scope, of this relation, out of every read.
    struct OneScope(&'static str);

    #[async_trait]
    impl GraphReader for OneScope {
        async fn read(&self, _: &str, _: &[String], _: &[GraphValue]) -> Result<Vec<Value>> {
            Ok(vec![
                json!({ "relation": self.0, "recall": false, "queue": false }),
            ])
        }

        async fn read_rows(
            &self,
            _: &str,
            _: &[String],
            _: &[Vec<GraphValue>],
        ) -> Result<Vec<Value>> {
            unreachable!("the scopes are one read")
        }
    }

    /// catches: a relation that is silently not kept out, and text that reaches a query.
    #[tokio::test]
    async fn a_scope_of_no_schema_label_is_an_error() {
        let kept_out = out_of_scope(&OneScope("finding-of"), |scope| scope.recall).await;
        assert_eq!(kept_out.unwrap(), BTreeSet::from(["finding-of".to_owned()]));

        let refused = out_of_scope(&OneScope("x; $b isa y"), |scope| scope.recall).await;
        assert!(
            matches!(&refused, Err(EpistemicError::Storage(m)) if m.contains("no schema label")),
            "{refused:?}"
        );
    }
}
