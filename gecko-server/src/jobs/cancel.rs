//! The cancel of a running job.

use std::sync::Arc;

use gecko_runtime::RunControl;
use tokio_util::sync::CancellationToken;

/// A running job's cancel, in the two forms work stops by: a flag that a sandbox polls,
/// and a future to wait on. Clones share the request.
#[derive(Clone, Debug, Default)]
pub struct JobCancel {
    flag: Arc<RunControl>,
    requested: CancellationToken,
}

impl JobCancel {
    /// Asks the job's work to stop.
    pub fn request(&self) {
        self.flag.request();
        self.requested.cancel();
    }

    /// Whether a stop was asked for.
    pub fn is_requested(&self) -> bool {
        self.flag.is_requested()
    }

    /// The flag a playbook run polls.
    pub fn flag(&self) -> &Arc<RunControl> {
        &self.flag
    }

    /// Completes once a stop is asked for, at once when it already was.
    pub async fn requested(&self) {
        self.requested.cancelled().await;
    }
}
