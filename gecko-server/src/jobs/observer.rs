//! Feeds a job's runtime events into its stream.

use gecko_runtime::{Observer, RuntimeEvent, RuntimeEventView};

use super::store::JobHandle;

/// An [`Observer`] that turns each runtime event into a progress frame of one job.
///
/// It never blocks: each event is one short critical section of the job store and a
/// non-blocking broadcast, so it is safe on async workers and blocking threads alike.
pub struct JobObserver(pub(crate) JobHandle);

impl Observer for JobObserver {
    fn event(&self, event: RuntimeEvent) {
        self.0.progress(RuntimeEventView::from(&event));
    }
}
