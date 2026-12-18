//! Point-in-time policy snapshot with a per-user address index for logarithmic
//! per-packet enforcement in the gateway data plane.
use crate::{Decision, Denial};
use outpost_audit::policy::{GatewayPolicy, Scope};
use outpost_protocol::{Range, device::tunnel_ipv4, is_public};
use sqlx::SqliteConnection;
use std::{
    collections::{BTreeMap, HashMap},
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveDevice {
    pub device_id: i64,
    pub user_id: i64,
    pub public_key: [u8; 32],
    pub tunnel_ip: Ipv4Addr,
}

#[derive(Clone, Copy, Debug)]
struct Report {
    id: i64,
    expires_at: i64,
    invalidated_at: Option<i64>,
}

// Each entry applies until the next boundary. None marks a gap between reports.
#[derive(Clone, Debug, Default)]
struct Reports(BTreeMap<u128, Option<Report>>);

impl Reports {
    fn lookup(&self, address: u128) -> Option<Report> {
        self.0.range(..=address).next_back().and_then(|(_, r)| *r)
    }

    fn overlay(&mut self, range: Range, report: Report) {
        // IPv4 lies strictly below u128::MAX in the shared address encoding.
        let start = range.first();
        let end = range.last() + 1;
        let after = self.lookup(end);
        while let Some((&key, _)) = self.0.range(start..end).next() {
            self.0.remove(&key);
        }
        self.0.insert(start, Some(report));
        self.0.insert(end, after);
    }
}

/// Consistent read-only snapshot of active devices and their users' reports.
#[derive(Clone, Debug, Default)]
pub struct PolicySnapshot {
    pub audit_window: Option<std::num::NonZeroU32>,
    devices: HashMap<i64, ActiveDevice>,
    reports: HashMap<i64, Arc<Reports>>,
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

        // SQL returns newest first. Overlay oldest first so a later report
        // always wins, including when it has since expired or been revoked.
        let mut reports: HashMap<i64, Reports> = HashMap::new();
        for row in target_rows.into_iter().rev() {
            let Some(range) = Range::from_bytes(&row.network, row.prefix).filter(Range::is_v4)
            else {
                continue;
            };
            reports.entry(row.user_id).or_default().overlay(
                range,
                Report {
                    id: row.application_id,
                    expires_at: row.expires_at,
                    invalidated_at: row.invalidated_at,
                },
            );
        }

        Self {
            devices,
            reports: reports.into_iter().map(|(k, v)| (k, Arc::new(v))).collect(),
            audit_window,
        }
    }

    // Move out retired reports for destruction off the packet loop.
    pub fn replace(&mut self, scope: Scope, mut update: Self) -> Self {
        match scope {
            Scope::Full => return std::mem::replace(self, update),
            Scope::User(id) => {
                self.devices.retain(|_, d| d.user_id != id);
                self.devices.extend(update.devices.drain());
                let old = self.reports.remove(&id);
                if let Some(rows) = update.reports.remove(&id) {
                    self.reports.insert(id, rows);
                }
                if let Some(rows) = old {
                    update.reports.insert(id, rows);
                }
            }
            Scope::Device(id) => {
                self.devices.remove(&id);
                if let Some(device) = update.devices.remove(&id) {
                    self.devices.insert(id, device);
                }
            }
            Scope::Settings => self.audit_window = update.audit_window,
            Scope::Heartbeat => {}
        }
        update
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
        if destination.is_ipv6() || !is_public(&target) {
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
        match self
            .reports
            .get(&user_id)
            .and_then(|index| index.lookup(target.first()))
        {
            None => Decision::Deny {
                reason: Denial::NoApplication,
            },
            Some(r) if r.invalidated_at.is_some() => Decision::Deny {
                reason: Denial::Invalidated,
            },
            Some(r) if r.expires_at <= now => Decision::Deny {
                reason: Denial::Expired,
            },
            Some(r) => Decision::Allow {
                application_id: r.id,
                expires_at: r.expires_at,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use outpost_audit::policy::TargetRow;

    #[test]
    fn scoped_user_update_shares_unrelated_users_reports_without_cloning() {
        let range = |ip: Ipv4Addr| Range::host(IpAddr::V4(ip)).first_bytes().to_vec();
        let mut master = PolicySnapshot::from_policy(GatewayPolicy {
            device_rows: vec![],
            target_rows: vec![
                TargetRow {
                    application_id: 1,
                    user_id: 1,
                    expires_at: 100,
                    invalidated_at: None,
                    network: range(Ipv4Addr::new(192, 0, 2, 1)),
                    prefix: 128,
                },
                TargetRow {
                    application_id: 2,
                    user_id: 2,
                    expires_at: 100,
                    invalidated_at: None,
                    network: range(Ipv4Addr::new(198, 51, 100, 1)),
                    prefix: 128,
                },
            ],
            audit_window: None,
        });
        let user2_before = master.reports[&2].clone();
        let delta = PolicySnapshot::from_policy(GatewayPolicy {
            device_rows: vec![],
            target_rows: vec![TargetRow {
                application_id: 3,
                user_id: 1,
                expires_at: 200,
                invalidated_at: None,
                network: range(Ipv4Addr::new(203, 0, 113, 1)),
                prefix: 128,
            }],
            audit_window: None,
        });
        let _retired = master.replace(Scope::User(1), delta);
        let cloned = master.clone();
        assert!(Arc::ptr_eq(&user2_before, &cloned.reports[&2]));
        assert!(!Arc::ptr_eq(&cloned.reports[&1], &user2_before));
    }
}
