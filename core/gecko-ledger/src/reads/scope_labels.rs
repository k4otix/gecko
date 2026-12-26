//! Which extension edges keep a belief out of a read by default.

use std::collections::BTreeSet;

use gecko_extension_api::{EdgeScope, GraphReader};

use crate::{Result, edges};

/// The relations whose stored scope `shows` turns down, such as `|scope| scope.recall`.
/// Usually there are none, and a read then needs no clause for them. A relation without a
/// stored scope is in scope everywhere.
pub(crate) async fn out_of_scope(
    snapshot: &dyn GraphReader,
    shows: impl Fn(EdgeScope) -> bool,
) -> Result<BTreeSet<String>> {
    Ok(edges::stored_scopes(snapshot)
        .await?
        .into_iter()
        .filter(|(_, scope)| !shows(*scope))
        .map(|(relation, _)| relation)
        .collect())
}
