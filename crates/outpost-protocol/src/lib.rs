//! Shared API types and validation for the Outpost workspace.
use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Overview {
    pub version: String,
    pub users: i64,
    pub disabled_users: i64,
    pub devices: i64,
    pub applications: i64,
    pub active_applications: i64,
    pub invalidated_applications: i64,
    pub audit_window_seconds: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Action {
    Allow,
    Deny,
}

/// Validate the submission format. This does not authorize network access.
pub fn parse_targets(input: &str) -> Result<Vec<Ipv4Net>, &'static str> {
    let mut targets = Vec::new();
    for entry in input.split(',') {
        let net = entry
            .trim()
            .parse::<Ipv4Net>()
            .map_err(|_| "需要逗号分隔的 IPv4 CIDR")?;
        if net.prefix_len() < 24 {
            return Err("每个网段最多 256 个地址");
        }
        if net.addr() != net.network() {
            return Err("CIDR 必须使用网络起始地址");
        }
        if net.hosts().any(|ip| {
            ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_multicast()
                || ip.octets()[0] == 0
                || ip.octets()[0] >= 240
        }) {
            return Err("不接受私网或本地保留地址");
        }
        targets.push(net);
    }
    targets.sort_unstable();
    targets.dedup();
    Ok(targets)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_every_item() {
        for invalid in [
            "",
            "10.1.2.3/32",
            "172.21.0.0/24",
            "192.168.1.0/24",
            "::1/128",
            "192.0.2.0/23",
            "192.0.2.1/24",
            "192.0.2.0/24,",
            "192.0.2.0/24,127.0.0.1/32",
        ] {
            assert!(parse_targets(invalid).is_err(), "{invalid}");
        }
        assert_eq!(
            parse_targets("192.0.2.0/24, 192.0.2.1/32,192.0.2.1/32")
                .unwrap()
                .len(),
            2
        );
    }
}

pub mod device;
