use crate::{app::router::rules::RuleMatcher, session::Session};

#[derive(Clone)]
pub struct InName {
    pub name: String,
    pub target: String,
}

impl std::fmt::Display for InName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} in-name {}", self.target, self.name)
    }
}

impl RuleMatcher for InName {
    fn apply(&self, sess: &Session) -> bool {
        sess.inbound_name.as_deref() == Some(&self.name)
    }

    fn target(&self) -> &str {
        self.target.as_str()
    }

    fn payload(&self) -> String {
        self.name.clone()
    }

    fn type_name(&self) -> &str {
        "IN-NAME"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::{Network, SocksAddr, Type};
    use std::net::SocketAddr;

    #[test]
    fn test_in_name_matcher() {
        let matcher = InName {
            name: "mixed-us".to_string(),
            target: "US-PROXY".to_string(),
        };

        let sess_match = Session {
            network: Network::Tcp,
            typ: Type::Socks5,
            source: "127.0.0.1:12345".parse::<SocketAddr>().unwrap(),
            destination: SocksAddr::Domain("example.com".to_string(), 443),
            inbound_name: Some("mixed-us".to_string()),
            ..Default::default()
        };
        assert!(matcher.apply(&sess_match));

        let sess_other = Session {
            inbound_name: Some("mixed-jp".to_string()),
            ..sess_match.clone()
        };
        assert!(!matcher.apply(&sess_other));

        let sess_none = Session {
            inbound_name: None,
            ..sess_match
        };
        assert!(!matcher.apply(&sess_none));
    }
}
