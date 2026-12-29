//! The network a playbook can use: connections the owner names in `gecko.toml`, with keys
//! from a credentials file, each off for a playbook until a person approves its program.
//!
//! A playbook names a connection and never an address. Everything here is read when it is
//! used, so that a change needs no restart.

pub(crate) mod address;
pub(crate) mod approvals;
pub(crate) mod client;
pub(crate) mod config;
pub(crate) mod credentials;
pub(crate) mod decision;
pub(crate) mod layer;
pub(crate) mod origin;
pub(crate) mod request;

#[cfg(test)]
pub(crate) mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    use super::config::{Connection, Connections, Found};
    use super::credentials::Credentials;

    /// The connection `c` to `url`, with the other lines of its table.
    pub(crate) fn connection(url: &str, table: &str) -> Connection {
        let config = format!("[connection.c]\nurl = \"{url}\"\n{table}\n");
        let connections = Connections::parse(&config, &Ok(Credentials::default()));
        match connections.find("c") {
            Found::Ready(connection) => connection.clone(),
            other => panic!("{config}: {other:?}"),
        }
    }

    /// The bytes of an answer that ends its connection.
    pub(crate) fn http_answer(status: u16, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
        let mut head = format!("HTTP/1.1 {status} X\r\ncontent-length: {}\r\n", body.len());
        for (name, value) in headers {
            head += &format!("{name}: {value}\r\n");
        }
        let mut answer = (head + "connection: close\r\n\r\n").into_bytes();
        answer.extend_from_slice(body);
        answer
    }

    /// A server on a real socket. It keeps each request as text and answers what its
    /// function returns, given how many came before; nothing means it hangs up.
    pub(crate) struct TestServer {
        port: u16,
        requests: Arc<Mutex<Vec<String>>>,
    }

    impl TestServer {
        pub(crate) fn start(
            answer: impl Fn(usize, &str) -> Vec<u8> + Send + 'static,
        ) -> TestServer {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let requests = Arc::new(Mutex::new(Vec::new()));
            let kept = Arc::clone(&requests);
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(mut stream) = stream else { return };
                    let request = read_request(&mut stream);
                    let before = {
                        let mut kept = kept.lock().unwrap();
                        kept.push(request.clone());
                        kept.len() - 1
                    };
                    // The client may have gone; what it saw is what the test is about.
                    let _ = stream.write_all(&answer(before, &request));
                }
            });
            TestServer { port, requests }
        }

        pub(crate) fn port(&self) -> u16 {
            self.port
        }

        pub(crate) fn url(&self) -> String {
            format!("http://127.0.0.1:{}", self.port)
        }

        pub(crate) fn requests(&self) -> Vec<String> {
            self.requests.lock().unwrap().clone()
        }
    }

    /// One request: its head, and the body its length announces.
    fn read_request(stream: &mut impl Read) -> String {
        let mut bytes = Vec::new();
        let mut chunk = [0; 4096];
        loop {
            let text = String::from_utf8_lossy(&bytes).into_owned();
            // A TLS greeting is no request, and waits for an answer.
            if bytes.first() == Some(&0x16) {
                return text;
            }
            if let Some((head, body)) = text.split_once("\r\n\r\n") {
                let length = head
                    .lines()
                    .filter_map(|line| line.split_once(':'))
                    .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                    .map_or(0, |(_, value)| value.trim().parse().unwrap());
                if body.len() >= length {
                    return text;
                }
            }
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => return text,
                Ok(read) => bytes.extend_from_slice(&chunk[..read]),
            }
        }
    }
}
