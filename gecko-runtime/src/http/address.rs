//! Which addresses a request may go to, judged when a name is resolved.

use std::net::{IpAddr, SocketAddr};

/// What a request may not reach on this computer, and whether it may reach it at all.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Judge {
    /// Whether the connection's `url` itself names this computer.
    pub(crate) names_loopback: bool,
    /// The ports of TypeDB and of gecko-server on this computer.
    pub(crate) own_ports: Vec<u16>,
}

impl Judge {
    /// Refuses `addr` when no connection may lead there, or this one may not. An IPv4 address
    /// inside an IPv6 one is judged as what it is.
    pub(crate) fn check(&self, addr: SocketAddr) -> Result<(), &'static str> {
        let ip = addr.ip().to_canonical();
        let (link_local, nowhere) = match ip {
            IpAddr::V4(ip) => (
                ip.is_link_local(),
                ip.octets()[0] == 0 || ip.is_broadcast() || ip.is_multicast(),
            ),
            IpAddr::V6(ip) => (
                ip.is_unicast_link_local(),
                ip.is_unspecified() || ip.is_multicast(),
            ),
        };
        if link_local {
            return Err("a link-local address");
        }
        if nowhere {
            return Err("an address that is no single host's");
        }
        if ip.is_loopback() {
            if !self.names_loopback {
                return Err("an address of this computer, which its `url` does not name");
            }
            if self.own_ports.contains(&addr.port()) {
                return Err("the port of TypeDB or of gecko-server");
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// catches: a name somebody else controls that leads to this computer or to a cloud's
    /// metadata address, in any spelling; a playbook that reaches TypeDB.
    #[test]
    fn addresses_are_judged_in_every_spelling() {
        let cases = [
            // address, allowed when `url` names a remote host, and when it names loopback
            ("93.184.216.34:443", true, true),
            ("10.0.0.7:443", true, true),
            ("[2606:2800:21f::1]:443", true, true),
            ("[fd00::7]:443", true, true),
            ("127.0.0.1:11434", false, true),
            ("127.8.8.8:80", false, true),
            ("[::1]:11434", false, true),
            ("[::ffff:127.0.0.1]:11434", false, true),
            ("127.0.0.1:1729", false, false),
            ("[::1]:1729", false, false),
            ("[::ffff:127.0.0.1]:1729", false, false),
            ("10.0.0.7:1729", true, true),
            ("169.254.169.254:80", false, false),
            ("[::ffff:169.254.169.254]:80", false, false),
            ("[fe80::1]:80", false, false),
            ("0.0.0.0:80", false, false),
            ("0.1.2.3:80", false, false),
            ("[::]:80", false, false),
            ("[::ffff:0.0.0.0]:80", false, false),
            ("255.255.255.255:80", false, false),
            ("224.0.0.1:80", false, false),
            ("[ff02::1]:80", false, false),
        ];
        for (addr, remote, local) in cases {
            for (names_loopback, allowed) in [(false, remote), (true, local)] {
                let judge = Judge {
                    names_loopback,
                    own_ports: vec![1729],
                };
                assert_eq!(
                    judge.check(addr.parse().unwrap()).is_ok(),
                    allowed,
                    "{addr}, names_loopback: {names_loopback}"
                );
            }
        }
    }
}
