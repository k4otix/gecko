//! The typed shape of a job: its id, kind, lifecycle state, result and event frames.

use std::borrow::Cow;
use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
#[cfg(feature = "cyber")]
use gecko_runtime::SyncIntelOutcome;
use gecko_runtime::{
    CheckOutcome, DownReport, ErrorEnvelope, ModelFetchOutcome, RunOutcome, RuntimeEventView,
    SyncOkfOutcome, SyncSensorsOutcome, SyncStixOutcome, UpReport,
};
use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::locks::HoldKind;

/// A job's identity, distinct from run ids and concept ids; serialized as a UUID string.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct JobId(Uuid);

impl JobId {
    /// A fresh random (v4) id.
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        JobId(Uuid::new_v4())
    }
}

impl fmt::Display for JobId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for JobId {
    type Err = uuid::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Uuid::parse_str(s).map(JobId)
    }
}

impl JsonSchema for JobId {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> Cow<'static, str> {
        "JobId".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({ "type": "string", "format": "uuid" })
    }
}

/// The operation a job runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum JobKind {
    TypedbUp,
    TypedbDown,
    ModelFetch,
    SyncOkf,
    SyncStix,
    SyncSensors,
    SyncIntel,
    PlaybookRun,
    Check,
}

impl From<JobKind> for HoldKind {
    fn from(kind: JobKind) -> Self {
        match kind {
            JobKind::TypedbUp => HoldKind::TypedbUp,
            JobKind::TypedbDown => HoldKind::TypedbDown,
            JobKind::ModelFetch => HoldKind::ModelFetch,
            JobKind::SyncOkf => HoldKind::SyncOkf,
            JobKind::SyncStix => HoldKind::SyncStix,
            JobKind::SyncSensors => HoldKind::SyncSensors,
            JobKind::SyncIntel => HoldKind::SyncIntel,
            JobKind::PlaybookRun => HoldKind::PlaybookRun,
            JobKind::Check => HoldKind::Check,
        }
    }
}

/// A job's lifecycle stage, without the data each stage carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    Queued,
    Running,
    Succeeded,
    Failed,
    Cancelled,
}

/// One job as the store holds it.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct JobRecord {
    pub id: JobId,
    pub kind: JobKind,
    /// The database the job works on, when it works on one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub database: Option<String>,
    #[serde(flatten)]
    pub state: JobState,
}

impl JobRecord {
    /// The record's lifecycle stage.
    pub fn status(&self) -> JobStatus {
        self.state.status()
    }

    /// The record without its result or error.
    pub fn summary(&self) -> JobSummary {
        JobSummary {
            id: self.id,
            kind: self.kind,
            database: self.database.clone(),
            status: self.status(),
            created_at: self.state.created_at(),
            started_at: self.state.started_at(),
            finished_at: self.state.finished_at(),
            run_id: match &self.state {
                JobState::Succeeded {
                    result: JobResult::PlaybookRun(run),
                    ..
                } => Some(run.run_id.clone()),
                _ => None,
            },
        }
    }
}

/// One job as the job list shows it: its stage and timestamps, without its result or
/// error.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct JobSummary {
    pub id: JobId,
    pub kind: JobKind,
    /// The database the job works on, when it works on one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub database: Option<String>,
    pub status: JobStatus,
    pub created_at: DateTime<Utc>,
    /// When the job started; absent while it is queued or when it failed before
    /// starting.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_at: Option<DateTime<Utc>>,
    /// When the job finished; absent while it is active.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<DateTime<Utc>>,
    /// The run a succeeded playbook run minted; absent for every other job.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
}

/// A job's lifecycle stage and the timestamps and outcome it has reached.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum JobState {
    /// Accepted and waiting to start.
    Queued { created_at: DateTime<Utc> },
    /// Doing its work.
    Running {
        created_at: DateTime<Utc>,
        started_at: DateTime<Utc>,
    },
    /// Finished with a result.
    Succeeded {
        created_at: DateTime<Utc>,
        started_at: DateTime<Utc>,
        finished_at: DateTime<Utc>,
        result: JobResult,
    },
    /// Finished with an error; `started_at` is absent when it failed before starting.
    Failed {
        created_at: DateTime<Utc>,
        #[serde(skip_serializing_if = "Option::is_none")]
        started_at: Option<DateTime<Utc>>,
        finished_at: DateTime<Utc>,
        error: ErrorEnvelope,
    },
    /// Ended by a cancel; `started_at` is absent when it was cancelled while queued.
    Cancelled {
        created_at: DateTime<Utc>,
        #[serde(skip_serializing_if = "Option::is_none")]
        started_at: Option<DateTime<Utc>>,
        finished_at: DateTime<Utc>,
    },
}

impl JobState {
    /// The stage, without its data.
    pub fn status(&self) -> JobStatus {
        match self {
            JobState::Queued { .. } => JobStatus::Queued,
            JobState::Running { .. } => JobStatus::Running,
            JobState::Succeeded { .. } => JobStatus::Succeeded,
            JobState::Failed { .. } => JobStatus::Failed,
            JobState::Cancelled { .. } => JobStatus::Cancelled,
        }
    }

    /// When the job was accepted.
    pub fn created_at(&self) -> DateTime<Utc> {
        match self {
            JobState::Queued { created_at }
            | JobState::Running { created_at, .. }
            | JobState::Succeeded { created_at, .. }
            | JobState::Failed { created_at, .. }
            | JobState::Cancelled { created_at, .. } => *created_at,
        }
    }

    /// When the job started, if it has.
    pub fn started_at(&self) -> Option<DateTime<Utc>> {
        match self {
            JobState::Queued { .. } => None,
            JobState::Running { started_at, .. } | JobState::Succeeded { started_at, .. } => {
                Some(*started_at)
            }
            JobState::Failed { started_at, .. } | JobState::Cancelled { started_at, .. } => {
                *started_at
            }
        }
    }

    /// When the job finished, if it has.
    pub fn finished_at(&self) -> Option<DateTime<Utc>> {
        match self {
            JobState::Succeeded { finished_at, .. }
            | JobState::Failed { finished_at, .. }
            | JobState::Cancelled { finished_at, .. } => Some(*finished_at),
            JobState::Queued { .. } | JobState::Running { .. } => None,
        }
    }

    /// Whether the job is still queued or running.
    pub fn is_active(&self) -> bool {
        self.finished_at().is_none()
    }
}

/// How a job's work ended.
#[derive(Clone, Debug, PartialEq)]
pub enum JobOutcome {
    Succeeded(JobResult),
    Failed(ErrorEnvelope),
    /// The work stopped because the job was cancelled.
    Cancelled,
}

impl From<Result<JobResult, ErrorEnvelope>> for JobOutcome {
    fn from(outcome: Result<JobResult, ErrorEnvelope>) -> Self {
        match outcome {
            Ok(result) => JobOutcome::Succeeded(result),
            Err(error) => JobOutcome::Failed(error),
        }
    }
}

/// What a successful job produced, tagged by its kind.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum JobResult {
    TypedbUp(UpReport),
    TypedbDown(DownReport),
    ModelFetch(ModelFetchOutcome),
    SyncOkf(SyncOkfOutcome),
    SyncStix(SyncStixOutcome),
    SyncSensors(SyncSensorsOutcome),
    #[cfg(feature = "cyber")]
    SyncIntel(Box<SyncIntelOutcome>),
    PlaybookRun(Box<RunOutcome>),
    /// A check's receipt, which holds nothing the command printed.
    Check(CheckOutcome),
}

/// One frame of a job's event stream, numbered by its per-job `seq`.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct JobEvent {
    pub seq: u64,
    #[serde(flatten)]
    pub frame: JobFrame,
}

impl JobEvent {
    /// Whether this frame ends the job's stream.
    pub fn is_terminal(&self) -> bool {
        self.frame.is_terminal()
    }
}

/// What a job event carries.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum JobFrame {
    /// A runtime progress event.
    Progress { event: RuntimeEventView },
    /// The job changed stage without finishing.
    State { record: JobRecord },
    /// The job succeeded; the stream's last frame.
    Result { record: JobRecord },
    /// The job failed; the stream's last frame.
    Error { record: JobRecord },
    /// The job was cancelled; the stream's last frame.
    Cancelled { record: JobRecord },
}

impl JobFrame {
    /// Whether this frame ends the job's stream.
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            JobFrame::Result { .. } | JobFrame::Error { .. } | JobFrame::Cancelled { .. }
        )
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;
    use gecko_runtime::ErrorCode;
    use serde_json::json;

    use super::*;

    fn t(secs: i64) -> DateTime<Utc> {
        Utc.timestamp_opt(1_800_000_000 + secs, 0).unwrap()
    }

    #[test]
    fn a_record_serializes_flat_with_its_status_tag() {
        let id = JobId::new();
        let record = JobRecord {
            id,
            kind: JobKind::SyncOkf,
            database: Some("db".into()),
            state: JobState::Running {
                created_at: t(0),
                started_at: t(1),
            },
        };
        let v = serde_json::to_value(&record).unwrap();
        assert_eq!(v["id"], json!(id.to_string()));
        assert_eq!(v["kind"], "sync_okf");
        assert_eq!(v["database"], "db");
        assert_eq!(v["status"], "running");
        assert!(v["started_at"].is_string());
    }

    fn playbook_run(state: JobState) -> JobRecord {
        JobRecord {
            id: JobId::new(),
            kind: JobKind::PlaybookRun,
            database: Some("db".into()),
            state,
        }
    }

    fn ran(run_id: &str) -> JobResult {
        JobResult::PlaybookRun(Box::new(RunOutcome {
            database: "db".into(),
            run_id: run_id.into(),
            actor: "alice".into(),
            concept_id: "playbooks/hello".into(),
            extensions: vec![],
            execution: gecko_runtime::ExecutionOutcome::succeeded(json!(null), 1),
            lifecycle: None,
            revoked_scopes: vec![],
        }))
    }

    #[test]
    fn a_succeeded_playbook_run_summary_carries_its_run_id() {
        let record = playbook_run(JobState::Succeeded {
            created_at: t(0),
            started_at: t(1),
            finished_at: t(2),
            result: ran("run-1"),
        });
        let summary = record.summary();
        assert_eq!(summary.run_id.as_deref(), Some("run-1"));
        assert_eq!(serde_json::to_value(&summary).unwrap()["run_id"], "run-1");
    }

    #[test]
    fn other_summaries_omit_run_id() {
        let error = ErrorEnvelope {
            code: ErrorCode::InvalidInput,
            field: None,
            message: "m".into(),
            details: None,
        };
        let records = [
            playbook_run(JobState::Queued { created_at: t(0) }),
            playbook_run(JobState::Running {
                created_at: t(0),
                started_at: t(1),
            }),
            playbook_run(JobState::Failed {
                created_at: t(0),
                started_at: Some(t(1)),
                finished_at: t(2),
                error,
            }),
            playbook_run(JobState::Cancelled {
                created_at: t(0),
                started_at: Some(t(1)),
                finished_at: t(2),
            }),
            JobRecord {
                id: JobId::new(),
                kind: JobKind::ModelFetch,
                database: None,
                state: JobState::Succeeded {
                    created_at: t(0),
                    started_at: t(1),
                    finished_at: t(2),
                    result: JobResult::ModelFetch(ModelFetchOutcome {
                        model_id: "m".into(),
                        dest: "/models/m".into(),
                        source: "https://example.invalid".into(),
                        outcome: gecko_runtime::ModelFetchStatus::CacheHit,
                        files: vec![],
                    }),
                },
            },
        ];
        for record in records {
            let summary = record.summary();
            assert_eq!(summary.run_id, None, "{record:?}");
            let v = serde_json::to_value(&summary).unwrap();
            assert!(v.get("run_id").is_none(), "{v}");
        }
    }

    #[test]
    fn a_failure_before_starting_omits_started_at_and_database() {
        let record = JobRecord {
            id: JobId::new(),
            kind: JobKind::ModelFetch,
            database: None,
            state: JobState::Failed {
                created_at: t(0),
                started_at: None,
                finished_at: t(2),
                error: ErrorEnvelope {
                    code: ErrorCode::InvalidInput,
                    field: None,
                    message: "m".into(),
                    details: None,
                },
            },
        };
        let v = serde_json::to_value(&record).unwrap();
        assert_eq!(v["status"], "failed");
        assert!(v.get("started_at").is_none(), "{v}");
        assert!(v.get("database").is_none(), "{v}");
        assert_eq!(v["error"]["code"], "INVALID_INPUT");
    }

    #[test]
    fn an_event_is_flat_with_its_type_and_seq() {
        let event = JobEvent {
            seq: 7,
            frame: JobFrame::Progress {
                event: RuntimeEventView::ModelFetchEnded,
            },
        };
        assert_eq!(
            serde_json::to_value(&event).unwrap(),
            json!({"seq": 7, "type": "progress", "event": {"name": "model_fetch_ended"}})
        );
    }

    #[test]
    fn job_ids_round_trip_through_their_string() {
        let id = JobId::new();
        assert_eq!(id.to_string().parse::<JobId>().unwrap(), id);
        assert!("not-a-uuid".parse::<JobId>().is_err());
        let schema = serde_json::to_value(schemars::schema_for!(JobId)).unwrap();
        assert_eq!(schema["type"], "string");
        assert_eq!(schema["format"], "uuid");
    }

    #[test]
    fn job_kinds_map_to_hold_kinds_of_the_same_name() {
        for kind in [
            JobKind::TypedbUp,
            JobKind::TypedbDown,
            JobKind::ModelFetch,
            JobKind::SyncOkf,
            JobKind::SyncStix,
            JobKind::SyncSensors,
            JobKind::SyncIntel,
            JobKind::PlaybookRun,
            JobKind::Check,
        ] {
            let wire = serde_json::to_value(kind).unwrap();
            assert_eq!(wire, json!(HoldKind::from(kind).as_str()));
        }
    }
}
