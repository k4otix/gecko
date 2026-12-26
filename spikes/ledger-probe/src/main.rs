//! Probes of TypeDB behaviour, run against a throwaway server.
//!
//! Every connection goes through [`with_probe_db`], which [`guard`]s the server
//! address and database name first and deletes the database afterwards.

mod head;
mod reads;
mod recursion;
mod seed;
mod stores;

use std::future::Future;
use std::panic::{AssertUnwindSafe, resume_unwind};
use std::time::Duration;

use anyhow::{Context, anyhow};
use clap::{Parser, Subcommand};
use futures_util::FutureExt;
use gecko_engine::db::router::{DbConfig, TlsMode, TypeDbRouter};
use ulid::Ulid;

/// The port of the TypeDB server that holds real data.
const SHARED_PORT: u16 = 1729;

/// The prefix of every database a probe creates.
const DATABASE_PREFIX: &str = "ledgerprobe_";

/// The schema under probe.
const CANDIDATE_SCHEMA: &str = include_str!("../schema/candidate.tql");

#[derive(Parser)]
#[command(about = "Probe TypeDB behaviour against a throwaway server")]
struct Cli {
    /// The throwaway server, as <host>:<port>.
    #[arg(long)]
    addr: String,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Define the candidate schema in a fresh database.
    Schema,
    /// Probe reads.
    Reads,
    /// Time the public reads of both stores over one written history.
    Stores,
    /// Probe recursion.
    Recursion,
    /// Probe the ledger head.
    Head,
}

/// Refuses a server or database that a probe must not touch: any spelling of
/// the shared port, an address that is not one `<host>:<port>`, or a database a
/// probe did not name.
fn guard(addr: &str, db: &str) -> Result<(), String> {
    let (host, port) = addr
        .rsplit_once(':')
        .ok_or_else(|| format!("address `{addr}` has no port"))?;
    // A colon left in the host is an unbracketed IPv6 address or a list of addresses,
    // where the text after the last colon is not the only port.
    let bracketed = host.starts_with('[') && host.ends_with(']') && !host.contains(',');
    if host.is_empty() || (host.contains(':') && !bracketed) {
        return Err(format!("address `{addr}` is not one <host>:<port>"));
    }
    let port: u16 = port
        .parse()
        .map_err(|_| format!("address `{addr}` has no readable port"))?;
    if port == SHARED_PORT {
        return Err(format!(
            "address `{addr}` is on the shared port {SHARED_PORT}"
        ));
    }
    if !db.starts_with(DATABASE_PREFIX) {
        return Err(format!(
            "database `{db}` does not start with `{DATABASE_PREFIX}`"
        ));
    }
    Ok(())
}

/// A throwaway database that [`with_probe_db`] created.
#[derive(Clone)]
struct ProbeDb {
    addr: String,
    name: String,
}

impl ProbeDb {
    /// A router onto this database with its own connection and write gate, so
    /// writers on two routers reach the server concurrently.
    fn router(&self) -> TypeDbRouter {
        TypeDbRouter::new(DbConfig {
            address: self.addr.clone(),
            database: self.name.clone(),
            username: "admin".to_string(),
            password: "password".to_string(),
            tls: TlsMode::Disabled,
        })
    }

    /// Deletes the database, waiting up to three seconds for transactions that
    /// are still closing.
    async fn delete(&self) -> anyhow::Result<()> {
        let mut router = self.router();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            match router.delete_database(&self.name).await {
                Ok(()) => return Ok(()),
                Err(e)
                    if e.to_string().contains("in use")
                        && tokio::time::Instant::now() < deadline =>
                {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Err(e) => return Err(anyhow!("database `{}` was not deleted: {e}", self.name)),
            }
        }
    }
}

/// Creates a `ledgerprobe_<ulid>` database on the server at `addr`, applies each
/// fragment of `schema` in turn, runs `f` on it, and deletes it whether the
/// schema and `f` succeeded, failed or panicked.
async fn with_probe_db<F, Fut, T>(addr: &str, schema: &[&str], f: F) -> anyhow::Result<T>
where
    F: FnOnce(ProbeDb) -> Fut,
    Fut: Future<Output = anyhow::Result<T>>,
{
    let db = ProbeDb {
        addr: addr.to_string(),
        name: format!(
            "{DATABASE_PREFIX}{}",
            Ulid::generate().to_string().to_lowercase()
        ),
    };
    guard(&db.addr, &db.name).map_err(|e| anyhow!(e))?;
    db.router()
        .ensure_database()
        .await
        .context("creating the probe database")?;

    let outcome = AssertUnwindSafe(async {
        let mut router = db.router();
        for fragment in schema {
            router.apply_schema(fragment).await?;
        }
        f(db.clone()).await
    })
    .catch_unwind()
    .await;
    let deleted = db.delete().await;

    match outcome {
        Ok(Ok(value)) => deleted.map(|()| value),
        Ok(Err(error)) => Err(match deleted {
            Ok(()) => error,
            Err(undeleted) => error.context(undeleted.to_string()),
        }),
        Err(panic) => {
            if let Err(undeleted) = deleted {
                eprintln!("{undeleted}");
            }
            resume_unwind(panic)
        }
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Schema => {
            with_probe_db(&cli.addr, &[CANDIDATE_SCHEMA], |db| async move {
                println!("schema defined in {}", db.name);
                Ok(())
            })
            .await
        }
        Command::Reads => reads::run(&cli.addr).await,
        Command::Stores => stores::run(&cli.addr).await,
        Command::Recursion => with_probe_db(&cli.addr, &[CANDIDATE_SCHEMA], recursion::run).await,
        Command::Head => with_probe_db(&cli.addr, &[CANDIDATE_SCHEMA], head::run).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_refuses_the_shared_port() {
        assert!(guard("localhost:1729", "ledgerprobe_x").is_err());
        assert!(guard("127.0.0.1:1729", "ledgerprobe_x").is_err());
    }

    #[test]
    fn guard_refuses_a_foreign_database_name() {
        assert!(guard("localhost:1730", "gecko-dev").is_err());
        assert!(guard("localhost:1730", "gecko").is_err());
    }

    #[test]
    fn guard_accepts_a_probe_database_on_another_port() {
        assert!(guard("localhost:1730", "ledgerprobe_01abc").is_ok());
    }

    #[test]
    fn guard_refuses_every_spelling_of_the_shared_port_and_unreadable_ports() {
        for addr in [
            "[::1]:1729",
            "typedb.example.test:1729",
            "localhost:01729",
            "localhost:1729,localhost:1730",
            "localhost",
            "localhost:",
            "localhost:typedb",
            "[::1]",
            "::1",
        ] {
            assert!(guard(addr, "ledgerprobe_x").is_err(), "accepted {addr}");
        }
    }
}
