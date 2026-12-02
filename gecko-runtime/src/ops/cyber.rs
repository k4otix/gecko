//! The cyber detect operations: coverage gaps, blindness, log-source
//! recommendations and precision, each read in one transaction.

use chrono::Utc;
use cyber_gecko::detect::{
    self, Blinded, CoverageGaps, DetectError, Precision, PrecisionRequest, PrecisionWindow,
    SourceRecommendation,
};
use serde::{Deserialize, Serialize};

use crate::error::RuntimeError;
use crate::ops::sync::require_cyber;
use crate::{Database, RuntimeInner};

/// The live techniques no claim holding now detects, in one database.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CoverageGapsOutcome {
    pub database: String,
    #[serde(flatten)]
    pub report: CoverageGaps,
}

/// The claims holding now that are blind or unassessed, in one database.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BlindedOutcome {
    pub database: String,
    #[serde(flatten)]
    pub report: Blinded,
}

/// The log sources to add to unblind claims, in one database.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SourceRecommendationOutcome {
    pub database: String,
    #[serde(flatten)]
    pub report: SourceRecommendation,
}

/// A detection's precision, in one database.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PrecisionOutcome {
    pub database: String,
    #[serde(flatten)]
    pub report: Precision,
}

/// The arguments of [`Database::precision`].
#[derive(Debug, Clone)]
pub struct PrecisionOpts {
    /// The detection logic's concept id.
    pub logic_id: String,
    /// The trailing window whose verdicts count.
    pub window: PrecisionWindow,
}

impl Database {
    /// The live techniques no claim holding now detects, and coverage by tactic.
    pub async fn coverage_gaps(&self) -> Result<CoverageGapsOutcome, RuntimeError> {
        let doing = "reading coverage gaps";
        require_cyber(&self.inner.extensions()?)?;
        let reader = self.snapshot(doing).await?;
        let report = detect::coverage_gaps(&reader, Utc::now())
            .await
            .map_err(|e| self.detect_error(e, doing))?;
        Ok(CoverageGapsOutcome {
            database: self.name.clone(),
            report,
        })
    }

    /// The claims holding now that are blind or unassessed on a declared platform.
    pub async fn blinded(&self) -> Result<BlindedOutcome, RuntimeError> {
        let doing = "checking blindness";
        require_cyber(&self.inner.extensions()?)?;
        let reader = self.snapshot(doing).await?;
        let report = detect::blinded(&reader, Utc::now())
            .await
            .map_err(|e| self.detect_error(e, doing))?;
        Ok(BlindedOutcome {
            database: self.name.clone(),
            report,
        })
    }

    /// The log sources to add, in order, to unblind the most claims.
    pub async fn recommend_sources(&self) -> Result<SourceRecommendationOutcome, RuntimeError> {
        let doing = "recommending log sources";
        require_cyber(&self.inner.extensions()?)?;
        let reader = self.snapshot(doing).await?;
        let report = detect::recommend_sources(&reader, Utc::now())
            .await
            .map_err(|e| self.detect_error(e, doing))?;
        Ok(SourceRecommendationOutcome {
            database: self.name.clone(),
            report,
        })
    }

    /// A detection's true-positive precision over a trailing window. A logic the
    /// database does not hold has no verdicts, so its precision is `None`.
    pub async fn precision(&self, opts: PrecisionOpts) -> Result<PrecisionOutcome, RuntimeError> {
        let doing = "reading precision";
        require_cyber(&self.inner.extensions()?)?;
        let req = PrecisionRequest::new(opts.logic_id, opts.window)
            .map_err(|e| self.detect_error(e, doing))?;
        let reader = self.snapshot(doing).await?;
        let report = detect::precision(&reader, Utc::now(), req)
            .await
            .map_err(|e| self.detect_error(e, doing))?;
        Ok(PrecisionOutcome {
            database: self.name.clone(),
            report,
        })
    }

    /// The runtime error for a detect failure while `doing`.
    pub(crate) fn detect_error(&self, err: DetectError, doing: &str) -> RuntimeError {
        detect_error(&self.inner, &self.name, err, doing)
    }
}

/// The runtime error for a detect failure in `database` while `doing`.
pub(crate) fn detect_error(
    inner: &RuntimeInner,
    database: &str,
    err: DetectError,
    doing: &str,
) -> RuntimeError {
    match err {
        DetectError::InvalidInput { field, message } => {
            RuntimeError::InvalidInput { field, message }
        }
        DetectError::NotFound {
            resource,
            id,
            message,
        } => RuntimeError::NotFound {
            resource,
            id,
            message,
        },
        DetectError::RetiredTechnique { message, .. } => RuntimeError::InvalidInput {
            field: "technique_id".to_string(),
            message,
        },
        DetectError::NotJudgeable { resource, message } => RuntimeError::NotFound {
            resource,
            id: database.to_string(),
            message,
        },
        DetectError::GraphChanged(message) | DetectError::Internal(message) => {
            RuntimeError::Internal {
                message: format!("{doing}: {message}"),
                source: None,
            }
        }
        DetectError::Malformed(message) => RuntimeError::Storage {
            message: format!("{doing}: {message}"),
            source: None,
        },
        DetectError::Epistemic(e) => inner.epistemic_error(e, Some(doing)),
    }
}
