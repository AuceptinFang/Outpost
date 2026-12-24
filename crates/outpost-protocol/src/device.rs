//! Control-plane messages. Pairing secrets are never part of a status snapshot.
use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

/// Snapshot version compared with the first SSE frame on every connection.
pub const POLICY_VERSION: &str = "x-outpost-policy-version";
pub const POLICY_STREAM: &str = "text/event-stream";
pub const KEEPALIVE_SECONDS: u64 = 25;

// Avoid campus VPN routes (10/8) and the shared address space used by Tailscale.
pub const TUNNEL_NETWORK: Ipv4Net = Ipv4Net::new_assert(Ipv4Addr::new(172, 31, 240, 0), 20);
pub const GATEWAY_TUNNEL_IP: Ipv4Addr = Ipv4Addr::from_bits(TUNNEL_NETWORK.addr().to_bits() + 1);
pub const TUNNEL_PREFIX: u8 = TUNNEL_NETWORK.prefix_len();
pub const TUNNEL_MTU: u16 = 1280;

/// Device IDs start at one, immediately after the reserved gateway address.
pub fn tunnel_ipv4(device_id: i64) -> Option<Ipv4Addr> {
    let offset = u32::try_from(device_id).ok()?;
    let ip = Ipv4Addr::from_bits(GATEWAY_TUNNEL_IP.to_bits().checked_add(offset)?);
    (offset > 0 && ip < TUNNEL_NETWORK.broadcast()).then_some(ip)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Registration {
    pub public_key: String,
    pub name: String,
    pub platform: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verifier: Option<String>,
}

#[derive(Deserialize, Serialize)]
pub struct Pairing {
    pub token: String,
    pub code: String,
    pub expires_at: i64,
    #[serde(default)]
    pub approved: bool,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct Scope {
    pub cidr: String,
    pub expires_at: i64,
}

impl Scope {
    pub fn is_ipv4(&self) -> bool {
        self.cidr.parse::<ipnet::Ipv4Net>().is_ok()
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct GatewayIdentity {
    pub endpoint: String,
    pub public_key: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct DeviceConfig {
    pub gateway: Option<GatewayIdentity>,
    pub device_id: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel_ip: Option<String>,
    pub subject: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    pub revision: i64,
    pub server_time: i64,
    pub scopes: Vec<Scope>,
}

#[test]
fn tunnel_network_avoids_campus_shared_addresses_and_public_targets() {
    for cidr in ["10.0.0.0/8", "100.64.0.0/10"] {
        let other: Ipv4Net = cidr.parse().unwrap();
        assert!(!other.contains(&TUNNEL_NETWORK) && !TUNNEL_NETWORK.contains(&other));
    }
    assert!(TUNNEL_NETWORK.addr().is_private());
    assert!(!crate::is_public(&crate::Range::new(TUNNEL_NETWORK.into())));
    assert_eq!(TUNNEL_PREFIX, 20);
    assert_eq!(GATEWAY_TUNNEL_IP, Ipv4Addr::new(172, 31, 240, 1));
}

#[test]
fn tunnel_ipv4_maps_devices_without_network_or_broadcast() {
    assert_eq!(tunnel_ipv4(0), None);
    assert_eq!(tunnel_ipv4(-1), None);
    assert_eq!(tunnel_ipv4(1), Some(Ipv4Addr::new(172, 31, 240, 2)));
    assert_eq!(tunnel_ipv4(255), Some(Ipv4Addr::new(172, 31, 241, 0)));
    assert_eq!(tunnel_ipv4(4_093), Some(Ipv4Addr::new(172, 31, 255, 254)));
    assert_eq!(tunnel_ipv4(4_094), None);
    assert_eq!(tunnel_ipv4(4_095), None);
    assert_eq!(tunnel_ipv4(i64::from(u32::MAX)), None);
}

#[test]
fn only_ipv4_cidrs_survive_sync_from_older_servers() {
    let mut scopes = ["192.0.2.0/24", "2001:db8::/64", "::ffff:192.0.2.1/128"]
        .map(|cidr| Scope {
            cidr: cidr.into(),
            expires_at: 60,
        })
        .to_vec();
    scopes.retain(Scope::is_ipv4);
    assert_eq!(scopes.len(), 1);
    assert_eq!(scopes[0].cidr, "192.0.2.0/24");
}
