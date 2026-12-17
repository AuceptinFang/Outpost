//! Control-plane messages. Pairing secrets are never part of a status snapshot.
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

pub const GATEWAY_TUNNEL_IP: Ipv4Addr = Ipv4Addr::new(100, 126, 0, 1);
pub const TUNNEL_PREFIX: u8 = 16;
pub const TUNNEL_MTU: u16 = 1280;

/// Deterministic per-device IPv4 tunnel address in `100.126.0.0/16`
/// (`100.126.0.2` through `100.126.255.254`).
pub fn tunnel_ipv4(device_id: i64) -> Option<Ipv4Addr> {
    let offset = u32::try_from(device_id).ok()?;
    if !(1..=65_533).contains(&offset) {
        return None;
    }
    Some(Ipv4Addr::from(u32::from(GATEWAY_TUNNEL_IP) + offset))
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Registration {
    pub public_key: String,
    pub name: String,
    pub platform: String,
}

#[derive(Deserialize, Serialize)]
pub struct Pairing {
    pub token: String,
    pub code: String,
    pub expires_at: i64,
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
    pub revision: i64,
    pub sync_seconds: u32,
    pub server_time: i64,
    pub scopes: Vec<Scope>,
}

#[test]
fn tunnel_ipv4_maps_devices_without_network_or_broadcast() {
    assert_eq!(tunnel_ipv4(0), None);
    assert_eq!(tunnel_ipv4(-1), None);
    assert_eq!(tunnel_ipv4(1), Some(Ipv4Addr::new(100, 126, 0, 2)));
    assert_eq!(tunnel_ipv4(65_533), Some(Ipv4Addr::new(100, 126, 255, 254)));
    assert_eq!(tunnel_ipv4(65_534), None);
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
