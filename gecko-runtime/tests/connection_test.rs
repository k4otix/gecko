//! The runtime's shared TypeDB connection against live TypeDB (`localhost:1729`):
//! one driver serves every operation and outlives each router, losing the server
//! discards it so the next request reconnects. Each test uses throwaway
//! databases; the real `gecko` database is never reached.

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use gecko_engine::db::router::{DbConfig, DbError, SharedConnection, TlsMode};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

const LIVE: &str = "127.0.0.1:1729";

/// A database name no other test run uses.
fn unique(prefix: &str) -> String {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{prefix}_{ts}_{}", std::process::id())
}

fn server(address: &str) -> DbConfig {
    DbConfig {
        address: address.to_string(),
        database: String::new(),
        username: "admin".to_string(),
        password: "password".to_string(),
        tls: TlsMode::Disabled,
    }
}

/// A TCP relay onto the live server that can be cut, standing in for a server
/// that goes away and comes back at the same address.
struct Relay {
    port: u16,
    accept: JoinHandle<()>,
    links: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

impl Relay {
    /// Starts relaying `port` (any free port for 0) to the live server.
    async fn start(port: u16) -> Relay {
        let listener = TcpListener::bind(("127.0.0.1", port))
            .await
            .expect("bind the relay port");
        let port = listener.local_addr().unwrap().port();
        let links: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::default();
        let held = Arc::clone(&links);
        let accept = tokio::spawn(async move {
            while let Ok((mut inbound, _)) = listener.accept().await {
                let link = tokio::spawn(async move {
                    if let Ok(mut outbound) = TcpStream::connect(LIVE).await {
                        let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                    }
                });
                held.lock().unwrap().push(link);
            }
        });
        Relay {
            port,
            accept,
            links,
        }
    }

    fn address(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }

    /// Closes the port and every relayed connection.
    async fn cut(self) {
        self.accept.abort();
        let _ = self.accept.await;
        for link in self.links.lock().unwrap().drain(..) {
            link.abort();
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Every router over one connection uses its one driver, which no router's drop
/// closes; a disconnect leaves a handle already taken working.
#[tokio::test(flavor = "multi_thread")]
async fn shared_routers_reuse_one_driver_that_outlives_each_router() {
    let conn = Arc::new(SharedConnection::new(server(LIVE)));
    let db = unique("gecko_conn_shared");
    let mut router = conn.router(&db);
    router.ensure_database().await.expect("create the database");
    let handle = router.graph_handle().await.expect("graph handle");
    drop(router);
    assert!(
        conn.is_connected(),
        "dropping a router keeps the driver open"
    );
    handle.begin_read().await.expect("the handle still reads");

    let names = conn.router("").list_databases().await.expect("list");
    assert!(names.contains(&db));

    let mut holder = conn.router(&db);
    let tx = holder.begin_read().await.expect("read transaction");
    conn.disconnect();
    assert!(!conn.is_connected());
    handle
        .begin_read()
        .await
        .expect("a handle taken before the disconnect keeps its driver");
    tx.query("match entity $t;")
        .await
        .expect("a transaction opened before the disconnect keeps its driver");
    drop((tx, holder));

    conn.router(&db)
        .delete_database(&db)
        .await
        .expect("delete the database");
    assert!(conn.is_connected(), "the next request reconnects");
}

/// A request that finds the server gone is unreachable and discards the driver,
/// so the request after the server returns reconnects.
#[tokio::test(flavor = "multi_thread")]
async fn losing_the_server_discards_the_driver_and_the_next_request_reconnects() {
    let relay = Relay::start(0).await;
    let port = relay.port;
    let conn = Arc::new(SharedConnection::new(server(&relay.address())));
    conn.router("")
        .list_databases()
        .await
        .expect("list through the relay");
    assert!(conn.is_connected());

    relay.cut().await;
    let lost = tokio::time::timeout(Duration::from_secs(60), conn.router("").list_databases())
        .await
        .expect("a lost server fails the request in time")
        .expect_err("the server is gone");
    assert!(matches!(lost, DbError::Unreachable(_)), "{lost:?}");
    assert!(!conn.is_connected(), "the lost driver is discarded");

    let relay = Relay::start(port).await;
    conn.router("")
        .list_databases()
        .await
        .expect("the next request reconnects");
    assert!(conn.is_connected());
    relay.cut().await;
}
