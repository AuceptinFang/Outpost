//! Shared API types and validation for the Outpost workspace.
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Allow,
    Deny,
}

pub mod targets;
pub use targets::{HostError, Range, Target, encode, is_public, parse_targets, resolved};

pub mod device;
