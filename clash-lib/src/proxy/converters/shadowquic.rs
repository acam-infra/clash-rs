use shadowquic::config::{
    PortHoppingCfg, default_alpn, default_blackhole_detection,
    default_congestion_control, default_gso, default_initial_mtu,
    default_keep_alive_interval, default_min_mtu, default_mtu_discovery,
    default_over_stream, default_port_hopping_enable, default_port_hopping_interval,
    default_port_hopping_jitter, default_zero_rtt,
};

use crate::{
    config::proxy::OutboundShadowQuic,
    proxy::shadowquic::{Handler, HandlerOptions},
    session::SocksAddr,
};

impl TryFrom<OutboundShadowQuic> for Handler {
    type Error = crate::Error;

    fn try_from(value: OutboundShadowQuic) -> Result<Self, Self::Error> {
        (&value).try_into()
    }
}

impl TryFrom<&OutboundShadowQuic> for Handler {
    type Error = crate::Error;

    fn try_from(s: &OutboundShadowQuic) -> Result<Self, Self::Error> {
        let port_hopping = match &s.port_hopping {
            Some(ph) => {
                let enable = ph.enable.unwrap_or_else(default_port_hopping_enable);
                let interval_ms = ph
                    .interval
                    .unwrap_or_else(|| *default_port_hopping_interval());
                if enable && interval_ms < 1000 {
                    return Err(crate::Error::InvalidConfig(format!(
                        "shadowquic port-hopping.interval must be at least 1000ms, \
                         got {interval_ms}ms"
                    )));
                }
                let interval = if interval_ms >= 1000 {
                    interval_ms.into()
                } else {
                    default_port_hopping_interval()
                };
                PortHoppingCfg {
                    enable,
                    interval,
                    interval_jitter: ph
                        .interval_jitter
                        .map(Into::into)
                        .unwrap_or_else(default_port_hopping_jitter),
                }
            }
            None => Default::default(),
        };

        let initial_mtu = s.initial_mtu.unwrap_or_else(default_initial_mtu);
        if initial_mtu < 1200 {
            return Err(crate::Error::InvalidConfig(format!(
                "shadowquic initial-mtu must be at least 1200, got {initial_mtu}"
            )));
        }
        let min_mtu = s
            .min_mtu
            .unwrap_or_else(|| default_min_mtu().min(initial_mtu));
        if min_mtu < 1200 || min_mtu > initial_mtu {
            return Err(crate::Error::InvalidConfig(format!(
                "shadowquic min-mtu ({min_mtu}) must be between 1200 and \
                 initial-mtu ({initial_mtu})"
            )));
        }

        Ok(Handler::new(
            s.common_opts.name.clone(),
            HandlerOptions {
                addr: SocksAddr::try_from((
                    s.common_opts.server.clone(),
                    s.common_opts.port,
                ))?
                .to_string(),
                password: s.password.clone(),
                username: s.username.clone(),
                server_name: s.server_name.clone(),
                alpn: s.alpn.clone().unwrap_or(default_alpn()),
                initial_mtu,
                congestion_control: s
                    .congestion_control
                    .clone()
                    .unwrap_or(default_congestion_control()),
                zero_rtt: s.zero_rtt.unwrap_or(default_zero_rtt()),
                over_stream: s.over_stream.unwrap_or(default_over_stream()),
                min_mtu,
                keep_alive_interval: s
                    .keep_alive_interval
                    .map(|v| (v as u64).into())
                    .unwrap_or_else(default_keep_alive_interval),
                blackhole_detection: s
                    .blackhole_detection
                    .unwrap_or_else(default_blackhole_detection),

                protect_path: None,
                socket_opt: Default::default(),
                gso: s.gso.unwrap_or(default_gso()),
                mtu_discovery: s.mtu_discovery.unwrap_or(default_mtu_discovery()),
                cipher_suite_preference: None,
                port_hopping,
                ..Default::default()
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_shadowquic_port_hopping_yaml_and_convert() {
        let yaml = r#"
name: sq-test
server: 127.0.0.1
port: 443
username: user
password: pass
server-name: example.com
keep-alive-interval: 15000
port-hopping:
  enable: true
  interval: 5s
  interval-jitter: 2000
"#;
        let cfg: OutboundShadowQuic = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(cfg.keep_alive_interval, Some(15000));
        let ph = cfg.port_hopping.as_ref().unwrap();
        assert_eq!(ph.enable, Some(true));
        assert_eq!(ph.interval, Some(5000));
        assert_eq!(ph.interval_jitter, Some(2000));

        let handler = Handler::try_from(&cfg).unwrap();
        let dbg = format!("{handler:?}");
        assert!(dbg.contains("enable: true"), "{dbg}");
        assert!(dbg.contains("DurationMs(5000)"), "{dbg}");
        assert!(dbg.contains("DurationMs(2000)"), "{dbg}");
        assert!(dbg.contains("DurationMs(15000)"), "{dbg}");
    }

    #[test]
    fn test_shadowquic_port_hopping_rejects_sub_second_interval() {
        let yaml = r#"
name: sq-bad
server: 127.0.0.1
port: 443
username: user
password: pass
server-name: example.com
port-hopping:
  enable: true
  interval: 500ms
"#;
        let cfg: OutboundShadowQuic = serde_yaml::from_str(yaml).unwrap();
        let err = Handler::try_from(&cfg).unwrap_err();
        assert!(err.to_string().contains("at least 1000ms"), "{err}");
    }

    #[test]
    fn test_shadowquic_initial_mtu_1200_clamps_default_min_mtu() {
        let yaml = r#"
name: sq-mtu-1200
server: 127.0.0.1
port: 443
username: user
password: pass
server-name: example.com
initial-mtu: 1200
"#;
        let cfg: OutboundShadowQuic = serde_yaml::from_str(yaml).unwrap();
        let handler = Handler::try_from(&cfg).unwrap();
        let dbg = format!("{handler:?}");
        assert!(dbg.contains("initial_mtu: 1200"), "{dbg}");
        assert!(dbg.contains("min_mtu: 1200"), "{dbg}");
    }

    #[test]
    fn test_shadowquic_rejects_initial_mtu_below_1200() {
        let yaml = r#"
name: sq-mtu-low
server: 127.0.0.1
port: 443
username: user
password: pass
server-name: example.com
initial-mtu: 1100
"#;
        let cfg: OutboundShadowQuic = serde_yaml::from_str(yaml).unwrap();
        let err = Handler::try_from(&cfg).unwrap_err();
        assert!(
            err.to_string()
                .contains("shadowquic initial-mtu must be at least 1200, got 1100"),
            "{err}"
        );
    }

    #[test]
    fn test_shadowquic_rejects_min_mtu_greater_than_initial_mtu() {
        let yaml = r#"
name: sq-mtu-mismatch
server: 127.0.0.1
port: 443
username: user
password: pass
server-name: example.com
initial-mtu: 1200
min-mtu: 1290
"#;
        let cfg: OutboundShadowQuic = serde_yaml::from_str(yaml).unwrap();
        let err = Handler::try_from(&cfg).unwrap_err();
        assert!(
            err.to_string().contains(
                "shadowquic min-mtu (1290) must be between 1200 and \
                 initial-mtu (1200)"
            ),
            "{err}"
        );
    }
}
