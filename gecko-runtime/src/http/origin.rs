//! Where a request goes: a scheme, a host and a port.

use std::fmt;

use url::{Host, Url};

/// An origin in its one normal form, so that two spellings of one place are equal.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct Origin {
    https: bool,
    host: Host<String>,
    port: u16,
}

impl Origin {
    /// The origin of `url`, which is `http` or `https`, with a host and no user name.
    pub(crate) fn of(url: &Url) -> Result<Origin, &'static str> {
        let https = match url.scheme() {
            "https" => true,
            "http" => false,
            _ => return Err("is neither `https` nor `http`"),
        };
        if !url.username().is_empty() || url.password().is_some() {
            return Err("holds a user name or password");
        }
        let host = url.host().ok_or("has no host")?.to_owned();
        if matches!(&host, Host::Domain(name) if name.ends_with('.')) {
            return Err("has a host that ends in a dot");
        }
        let port = url.port_or_known_default().ok_or("has no port")?;
        Ok(Origin { https, host, port })
    }

    /// Reads the name of a credentials entry: a bare host, which means `https` on port 443
    /// and nothing else, or a whole origin such as `https://api.example.com:8443`.
    pub(crate) fn parse_entry(entry: &str) -> Result<Origin, &'static str> {
        let bare = !entry.contains("://");
        let text = if bare {
            format!("https://{entry}")
        } else {
            entry.to_string()
        };
        let url = Url::parse(&text).map_err(|_| "is not a host or an origin")?;
        let rest = text.split_once("://").map_or("", |(_, rest)| rest);
        if rest.contains(['/', '?', '#', '\\']) || url.path() != "/" {
            return Err("holds more than an origin: leave out the path");
        }
        let origin = Origin::of(&url)?;
        let has_port = rest.rsplit(']').next().is_some_and(|end| end.contains(':'));
        if bare && has_port {
            return Err("has a port: write the whole origin, with `https://` or `http://`");
        }
        Ok(origin)
    }

    pub(crate) fn is_https(&self) -> bool {
        self.https
    }

    pub(crate) fn port(&self) -> u16 {
        self.port
    }

    /// Whether the host is itself a name of this computer: `localhost` or a loopback address.
    pub(crate) fn names_loopback(&self) -> bool {
        match &self.host {
            Host::Domain(name) => name == "localhost",
            Host::Ipv4(ip) => ip.is_loopback(),
            Host::Ipv6(ip) => ip.is_loopback(),
        }
    }
}

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scheme = if self.https { "https" } else { "http" };
        write!(f, "{scheme}://{}:{}", self.host, self.port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// catches: a key for `https` that is also sent over readable `http`, or to another port;
    /// two spellings of one origin taken for two.
    #[test]
    fn a_credentials_entry_names_one_origin() {
        for (entry, origin) in [
            ("api.example.com", "https://api.example.com:443"),
            ("API.Example.com", "https://api.example.com:443"),
            ("https://api.example.com", "https://api.example.com:443"),
            ("https://api.example.com:443", "https://api.example.com:443"),
            (
                "https://api.example.com:8443",
                "https://api.example.com:8443",
            ),
            ("http://model.lan:8080", "http://model.lan:8080"),
            ("http://api.example.com", "http://api.example.com:80"),
            ("[2001:DB8::1]", "https://[2001:db8::1]:443"),
            ("http://[::1]:11434", "http://[::1]:11434"),
            ("http://127.1:80", "http://127.0.0.1:80"),
        ] {
            let parsed = Origin::parse_entry(entry).unwrap_or_else(|e| panic!("{entry}: {e}"));
            assert_eq!(parsed.to_string(), origin, "{entry}");
        }
    }

    /// catches: an entry that says something its key would not obey.
    #[test]
    fn an_entry_that_is_no_origin_is_refused() {
        for (entry, why) in [
            ("api.example.com:8443", "has a port"),
            ("[::1]:8443", "has a port"),
            ("api.example.com:443", "has a port"),
            ("api.example.com/v1", "leave out the path"),
            ("https://api.example.com/", "leave out the path"),
            ("https://api.example.com?x", "leave out the path"),
            ("me@api.example.com", "a user name"),
            ("api.example.com.", "ends in a dot"),
            ("ftp://api.example.com", "neither"),
            ("", "not a host"),
            ("two words", "not a host"),
        ] {
            let error = Origin::parse_entry(entry).expect_err(entry);
            assert!(error.contains(why), "{entry:?}: {error}");
        }
    }

    /// catches: a name that somebody else controls taken for this computer.
    #[test]
    fn only_a_loopback_host_names_this_computer() {
        for (url, names) in [
            ("http://localhost:1/", true),
            ("http://127.0.0.1:1/", true),
            ("http://127.9.9.9:1/", true),
            ("http://[::1]:1/", true),
            ("http://localhost.example.com/", false),
            ("http://0.0.0.0/", false),
            ("http://[::ffff:127.0.0.1]/", false),
            ("http://10.0.0.1/", false),
        ] {
            let origin = Origin::of(&Url::parse(url).unwrap()).unwrap();
            assert_eq!(origin.names_loopback(), names, "{url}");
        }
    }
}
