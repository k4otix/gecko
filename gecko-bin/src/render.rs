//! Renders [`gecko_runtime::RuntimeEvent`]s as the progress lines the CLI prints.

use gecko_runtime::{Observer, RuntimeEvent};

/// An [`Observer`] that prints each event the way the CLI shows it on stdout.
pub struct CliObserver;

impl Observer for CliObserver {
    fn event(&self, event: RuntimeEvent) {
        if let RuntimeEvent::DownloadingTypeDb {
            version,
            archive,
            url,
        } = event
        {
            println!(
                "Downloading pinned TypeDB {version} → {}",
                archive.display()
            );
            println!("  Source: {url}");
        }
    }
}
