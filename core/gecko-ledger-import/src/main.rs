//! Moves the memory of a database of the mem-gecko schema into a new run-ledger database: see
//! `gecko-ledger-import --help`.

use std::fs::OpenOptions;
use std::io::{BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, ensure};
use clap::{Args, Parser, Subcommand};
use gecko_engine::db::RouterGraphStore;
use gecko_engine::db::router::{DbConfig, TlsMode, TypeDbRouter};
use gecko_extension_api::GraphSnapshots;
use gecko_ledger_import::{Source, file};

/// How many instants of each time a comparison takes unless told otherwise.
const POINTS: usize = 8;

/// Moves the memory of an old database into a new one.
///
/// Export the old database, prepare the new one (apply its schema and sync the bundles the
/// old one had), import the file into it, then run `gecko index rebuild` on it: embeddings
/// are not exported. The old database is only read.
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(flatten)]
    server: Server,
    #[command(subcommand)]
    command: Command,
}

#[derive(Args)]
struct Server {
    /// Address of the TypeDB server
    #[arg(long, default_value = "localhost:1729", global = true)]
    address: String,
    #[arg(long, default_value = "admin", global = true)]
    username: String,
    #[arg(
        long,
        env = "GECKO_TYPEDB_PASSWORD",
        hide_env_values = true,
        default_value = "password",
        global = true
    )]
    password: String,
    /// Use TLS
    #[arg(long, global = true)]
    tls: bool,
    /// CA certificate for TLS
    #[arg(long, global = true)]
    ca_cert: Option<PathBuf>,
}

#[derive(Subcommand)]
enum Command {
    /// Write everything the memory of a database holds to a new file
    Export {
        /// The old database
        #[arg(long)]
        from: String,
        /// The file to write; it must not exist
        #[arg(long)]
        file: PathBuf,
    },
    /// Write an exported memory to a new database that has none, whole or not at all
    Import {
        #[arg(long)]
        file: PathBuf,
        /// The new database, its schema applied and its bundles synced
        #[arg(long)]
        to: String,
        /// The old database, to compare the new one with afterwards as `verify` does
        #[arg(long)]
        verify_from: Option<String>,
    },
    /// Compare what each actor believes in the two databases; exits with 1 on a difference
    Verify {
        /// The old database
        #[arg(long)]
        from: String,
        /// The new database
        #[arg(long)]
        to: String,
        /// How many instants of world time, and of recorded time, to compare at
        #[arg(long, default_value_t = POINTS)]
        points: usize,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let Cli { server, command } = Cli::parse();
    match command {
        Command::Export { from, file } => server.export(&from, &file).await,
        Command::Import {
            file,
            to,
            verify_from,
        } => {
            server.import(&file, &to).await?;
            match verify_from {
                Some(from) => server.verify(&from, &to, POINTS).await,
                None => Ok(()),
            }
        }
        Command::Verify { from, to, points } => server.verify(&from, &to, points).await,
    }
}

impl Server {
    fn router(&self, database: &str) -> TypeDbRouter {
        TypeDbRouter::new(DbConfig {
            address: self.address.clone(),
            database: database.to_owned(),
            username: self.username.clone(),
            password: self.password.clone(),
            tls: if self.tls {
                TlsMode::Enabled {
                    ca_cert: self.ca_cert.clone(),
                }
            } else {
                TlsMode::Disabled
            },
        })
    }

    /// The existing `database`, and its schema.
    async fn open(&self, database: &str) -> Result<(Arc<RouterGraphStore>, String)> {
        let mut router = self.router(database);
        let schema = router
            .database_schema()
            .await
            .with_context(|| format!("cannot open the database `{database}`"))?;
        let handle = router.graph_handle().await?;
        Ok((Arc::new(RouterGraphStore::from_handle(handle)), schema))
    }

    async fn export(&self, from: &str, path: &Path) -> Result<()> {
        let (store, schema) = self.open(from).await?;
        let snapshot = store.snapshot().await?;
        let export = gecko_ledger_import::export(Source {
            snapshot: &*snapshot,
            schema: &schema,
        })
        .await?;
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        // It holds private beliefs.
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let at = || format!("cannot write {}", path.display());
        let mut out = BufWriter::new(options.open(path).with_context(at)?);
        file::write(&export, &mut out).with_context(at)?;
        out.flush().with_context(at)?;
        out.get_ref().sync_all().with_context(at)?;
        for (kind, n) in export.counts() {
            println!("{kind}: {n}");
        }
        println!("exported to {}; embeddings are left out", path.display());
        Ok(())
    }

    async fn import(&self, path: &Path, to: &str) -> Result<()> {
        let input = std::fs::File::open(path);
        let input = input.with_context(|| format!("cannot read {}", path.display()))?;
        let export = file::read(BufReader::new(input))?;
        let (store, _) = self.open(to).await?;
        print!("{}", gecko_ledger_import::import(&*store, &export).await?);
        Ok(())
    }

    async fn verify(&self, from: &str, to: &str, points: usize) -> Result<()> {
        let (old, schema) = self.open(from).await?;
        let (new, _) = self.open(to).await?;
        let snapshot = old.snapshot().await?;
        let source = Source {
            snapshot: &*snapshot,
            schema: &schema,
        };
        let found = gecko_ledger_import::verify(source, new, chrono::Utc::now(), points).await?;
        print!("{found}");
        ensure!(found.differences.is_empty(), "the databases differ");
        Ok(())
    }
}
