//! Control-plane messages. Pairing secrets are never part of a status snapshot.
use serde::{Deserialize, Serialize};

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

#[derive(Clone, Serialize, Deserialize)]
pub struct GatewayIdentity {
    pub endpoint: String,
    pub public_key: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct DeviceConfig {
    pub gateway: Option<GatewayIdentity>,
    pub device_id: i64,
    pub subject: String,
    pub revision: i64,
    pub sync_seconds: u32,
    pub server_time: i64,
    pub scopes: Vec<Scope>,
}
