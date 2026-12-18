//! Point-in-time policy snapshot loaded from the control database for O(1)
//! per-packet enforcement in the gateway data plane.
use crate::{Decision, Denial};
use outpost_audit::policy::GatewayPolicy;
use outpost_protocol::{Range, device::tunnel_ipv4, is_public};
use sqlx::SqliteConnection;
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveDevice {
    pub device_id: i64,
    pub user_id: i64,
    pub public_key: [u8; 32],
    pub tunnel_ip: Ipv4Addr,
}

#[derive(Clone, Debug)]
struct Report {
    id: i64,
    expires_at: i64,
    invalidated_at: Option<i64>,
    ranges: Vec<Range>,
}

/// Consistent read-only snapshot of active devices and their users' reports.
#[derive(Clone, Debug, Default)]
pub struct PolicySnapshot {
    pub audit_window: Option<std::num::NonZeroU32>,
    devices: HashMap<i64, ActiveDevice>,
    reports: HashMap<i64, Vec<Report>>,
}

impl PolicySnapshot {
    pub async fn load(db: &mut SqliteConnection) -> Result<Self, sqlx::Error> {
        Ok(Self::from_policy(GatewayPolicy::load(db).await?))
    }

    pub fn from_policy(policy: GatewayPolicy) -> Self {
        let GatewayPolicy {
            device_rows,
            target_rows,
            audit_window,
        } = policy;
        let mut devices = HashMap::with_capacity(device_rows.len());
        for row in device_rows {
            let Ok(public_key): Result<[u8; 32], _> = row.public_key.try_into() else {
                continue;
            };
            let Some(tunnel_ip) = tunnel_ipv4(row.id) else {
                continue;
            };
            devices.insert(
                row.id,
                ActiveDevice {
                    device_id: row.id,
                    user_id: row.user_id,
                    public_key,
                    tunnel_ip,
                },
            );
        }

        let mut reports: HashMap<i64, Vec<Report>> = HashMap::new();
        for row in target_rows {
            let Some(range) = Range::from_bytes(&row.network, row.prefix) else {
                continue;
            };
            let list = reports.entry(row.user_id).or_default();
            if let Some(last) = list.last_mut()
                && last.id == row.application_id
            {
                last.ranges.push(range);
            } else {
                list.push(Report {
                    id: row.application_id,
                    expires_at: row.expires_at,
                    invalidated_at: row.invalidated_at,
                    ranges: vec![range],
                });
            }
        }

        Self {
            devices,
            reports,
            audit_window,
        }
    }

    pub fn devices(&self) -> impl Iterator<Item = &ActiveDevice> {
        self.devices.values()
    }

    pub fn get_device(&self, device_id: i64) -> Option<&ActiveDevice> {
        self.devices.get(&device_id)
    }

    /// Evaluate authorization for one destination at Unix timestamp `now`.
    pub fn decide(&self, user_id: i64, device_id: i64, destination: IpAddr, now: i64) -> Decision {
        let target = Range::host(destination);
        if !is_public(&target) {
            return Decision::Deny {
                reason: Denial::InvalidDestination,
            };
        }
        let Some(dev) = self.devices.get(&device_id) else {
            return Decision::Deny {
                reason: Denial::InactiveIdentity,
            };
        };
        if dev.user_id != user_id {
            return Decision::Deny {
                reason: Denial::InactiveIdentity,
            };
        }
        let Some(user_reports) = self.reports.get(&user_id) else {
            return Decision::Deny {
                reason: Denial::NoApplication,
            };
        };
        for report in user_reports {
            if report.ranges.iter().any(|r| r.contains(&target)) {
                if report.invalidated_at.is_some() {
                    return Decision::Deny {
                        reason: Denial::Invalidated,
                    };
                }
                if report.expires_at > now {
                    return Decision::Allow {
                        application_id: report.id,
                        expires_at: report.expires_at,
                    };
                }
                return Decision::Deny {
                    reason: Denial::Expired,
                };
            }
        }
        Decision::Deny {
            reason: Denial::NoApplication,
        }
    }
}
