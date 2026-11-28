use ipnet::IpNet;

use crate::{
    Error,
    config::{config, def},
};

pub fn convert(
    before: Option<def::TunConfig>,
) -> Result<config::TunConfig, crate::Error> {
    match before {
        Some(t) => {
            let (route_all, routes) = routes(&t)?;
            Ok(config::TunConfig {
                enable: t.enable,
                device_id: t.device_id,
                route_all,
                routes,
                gateway: t.gateway.parse().map_err(|x| {
                    Error::InvalidConfig(format!("parse tun gateway: {x}"))
                })?,
                gateway_v6: t
                    .gateway_v6
                    .map(|x| {
                        x.parse().map_err(|x| {
                            Error::InvalidConfig(format!(
                                "parse tun gateway_v6: {x}"
                            ))
                        })
                    })
                    .transpose()?,
                mtu: t.mtu,
                so_mark: t.so_mark,
                route_table: t.route_table,
                dns_hijack: match t.dns_hijack {
                    def::DnsHijack::Switch(b) => b,
                    def::DnsHijack::List(targets) => !targets.is_empty(),
                },
            })
        }
        None => Ok(config::TunConfig::default()),
    }
}

// Windows and macOS install two /1 routes to outrank the physical default
// route.
fn routes(tun: &def::TunConfig) -> Result<(bool, Vec<IpNet>), Error> {
    let native = tun
        .routes
        .iter()
        .flatten()
        .map(|route| route.parse())
        .collect::<Result<Vec<IpNet>, _>>()
        .map_err(|e| Error::InvalidConfig(format!("parse tun routes: {e}")))?;
    if tun.auto_route != Some(true) {
        return Ok((tun.route_all, native));
    }
    if tun.route_address.is_empty() && tun.route_exclude_address.is_empty() {
        return Ok((true, Vec::new()));
    }

    let mut selected = tun.route_address.clone();
    if selected.is_empty() {
        selected.push(ipnet::Ipv4Net::default().into());
        if tun.gateway_v6.is_some() {
            selected.push(ipnet::Ipv6Net::default().into());
        }
    }
    selected.extend(native);
    let mut routes = Vec::new();
    for network in IpNet::aggregate(&selected) {
        collect_routes(network, &tun.route_exclude_address, &mut routes);
    }
    Ok((false, routes))
}

fn collect_routes(network: IpNet, excluded: &[IpNet], routes: &mut Vec<IpNet>) {
    if excluded.iter().any(|range| range.contains(&network)) {
        return;
    }
    if network.prefix_len() == 0
        || excluded.iter().any(|range| network.contains(range))
    {
        // A strict subnet or the default route always has room for another
        // prefix bit.
        for subnet in network.subnets(network.prefix_len() + 1).unwrap() {
            collect_routes(subnet, excluded, routes);
        }
    } else {
        routes.push(network);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(yaml: &str) -> config::TunConfig {
        convert(Some(serde_yaml::from_str(yaml).unwrap())).unwrap()
    }

    #[test]
    fn verge_tun_switch_and_native_routes() {
        let tun = parse(
            "enable: true\ndevice: Mihomo\nauto-route: true\ndns-hijack: ['any:53']",
        );
        assert!(tun.enable && tun.route_all && tun.dns_hijack);
        assert_eq!(tun.device_id, "Mihomo");
        let tun = parse(
            "enable: true\nauto-route: false\nroute-address: \
             [192.0.2.0/24]\ndns-hijack: []",
        );
        assert!(!tun.route_all && !tun.dns_hijack && tun.routes.is_empty());
        let tun = parse("enable: true\nroutes: [192.0.2.0/24]");
        assert_eq!(tun.routes, ["192.0.2.0/24".parse::<IpNet>().unwrap()]);
    }

    #[test]
    fn verge_excluded_routes() {
        let tun = parse(
            "enable: true\nauto-route: true\nroute-address: [192.0.2.0/24, \
             '2001:db8::/64']\nroute-exclude-address: [192.0.2.0/25, \
             '2001:db8::/64']",
        );
        assert!(!tun.route_all);
        assert_eq!(tun.routes, ["192.0.2.128/25".parse::<IpNet>().unwrap()]);
        let tun = parse(
            "enable: true\nauto-route: true\nroute-exclude-address: [0.0.0.0/1]",
        );
        assert_eq!(tun.routes, ["128.0.0.0/1".parse::<IpNet>().unwrap()]);
    }
}
