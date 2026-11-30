use crate::{
    app::router::rules::{RuleMatcher, port::PortRange},
    session::Session,
};

#[derive(Clone)]
pub struct InPort {
    pub ports: Vec<PortRange>,
    pub raw: String,
    pub target: String,
}

impl std::fmt::Display for InPort {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} in-port {}", self.target, self.raw)
    }
}

impl RuleMatcher for InPort {
    fn apply(&self, sess: &Session) -> bool {
        sess.inbound_port
            .is_some_and(|p| self.ports.iter().any(|range| range.contains(p)))
    }

    fn target(&self) -> &str {
        self.target.as_str()
    }

    fn payload(&self) -> String {
        self.raw.clone()
    }

    fn type_name(&self) -> &str {
        "IN-PORT"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::{Network, SocksAddr, Type};
    use std::net::SocketAddr;

    #[test]
    fn test_in_port_matcher() {
        let matcher = InPort {
            ports: vec![PortRange::Single(7890), PortRange::Range(17890, 17895)],
            raw: "7890/17890-17895".to_string(),
            target: "PROXY".to_string(),
        };

        let base = Session {
            network: Network::Tcp,
            typ: Type::Socks5,
            source: "127.0.0.1:12345".parse::<SocketAddr>().unwrap(),
            destination: SocksAddr::Domain("example.com".to_string(), 443),
            ..Default::default()
        };

        assert!(matcher.apply(&Session {
            inbound_port: Some(7890),
            ..base.clone()
        }));
        assert!(matcher.apply(&Session {
            inbound_port: Some(17893),
            ..base.clone()
        }));
        assert!(!matcher.apply(&Session {
            inbound_port: Some(7891),
            ..base.clone()
        }));
        assert!(!matcher.apply(&Session {
            inbound_port: None,
            ..base
        }));
    }
}
