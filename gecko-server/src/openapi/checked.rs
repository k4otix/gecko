//! The checks the registry runs before a route's own extractors: its feature gates,
//! then its query keys against the ones its operation documents.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use axum::extract::Request;
use axum::handler::Handler;
use axum::response::{IntoResponse, Response};

use crate::error::ApiError;
use crate::state::AppState;

/// A feature gate: `Ok` when the server state enables the route's feature, else the
/// `403 FEATURE_DISABLED` answer.
pub type Gate = fn(&AppState) -> Result<(), ApiError>;

/// `inner`, answering first with the first gate that refuses, then with `400
/// INVALID_INPUT` for the first query key not in `allowed`.
pub(crate) struct Checked<H> {
    pub(crate) inner: H,
    pub(crate) allowed: Arc<[String]>,
    pub(crate) gates: Arc<[Gate]>,
}

impl<H: Clone> Clone for Checked<H> {
    fn clone(&self) -> Self {
        Checked {
            inner: self.inner.clone(),
            allowed: Arc::clone(&self.allowed),
            gates: Arc::clone(&self.gates),
        }
    }
}

/// The refusal of the first key of `query` that `allowed` does not hold, decoded as
/// the extractors decode it.
fn unknown_key(query: &str, allowed: &[String]) -> Option<ApiError> {
    let key = form_urlencoded::parse(query.as_bytes())
        .map(|(key, _)| key)
        .find(|key| !allowed.iter().any(|a| a == key))?;
    let accepts = if allowed.is_empty() {
        "this route accepts none".to_string()
    } else {
        format!("this route accepts: {}", allowed.join(", "))
    };
    let field = (!key.is_empty()).then(|| key.to_string());
    Some(ApiError::invalid_input_at(
        field,
        format!("unknown query parameter `{key}`; {accepts}"),
    ))
}

impl<H, T> Handler<T, AppState> for Checked<H>
where
    H: Handler<T, AppState>,
    T: 'static,
{
    type Future = Pin<Box<dyn Future<Output = Response> + Send>>;

    fn call(self, req: Request, state: AppState) -> Self::Future {
        for gate in self.gates.iter() {
            if let Err(refusal) = gate(&state) {
                return Box::pin(async move { refusal.into_response() });
            }
        }
        if let Some(refusal) = unknown_key(req.uri().query().unwrap_or(""), &self.allowed) {
            return Box::pin(async move { refusal.into_response() });
        }
        Box::pin(self.inner.call(req, state))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allowed(keys: &[&str]) -> Vec<String> {
        keys.iter().map(|k| k.to_string()).collect()
    }

    #[test]
    fn only_undocumented_keys_are_refused() {
        assert!(unknown_key("", &allowed(&[])).is_none());
        assert!(unknown_key("a=1&b=2&a=3", &allowed(&["a", "b"])).is_none());
        let refusal = unknown_key("a=1&c=2&d=3", &allowed(&["a", "b"])).unwrap();
        assert_eq!(refusal.field.as_deref(), Some("c"));
        assert!(
            refusal.message.contains("accepts: a, b"),
            "{}",
            refusal.message
        );
        let refusal = unknown_key("x=1", &allowed(&[])).unwrap();
        assert!(
            refusal.message.contains("accepts none"),
            "{}",
            refusal.message
        );
    }
}
