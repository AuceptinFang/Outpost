//! Point-in-time policy snapshot loaded from the control database for O(1)
//! per-packet enforcement in the gateway data plane.
use crate::{Decision, Denial};
use outpost_protocol::{Range, device::tunnel_ipv4, is_public};
use sqlx::{Connection, SqliteConnection};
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

#[derive(sqlx::FromRow)]
struct DeviceRow {
    id: i64,
    user_id: i64,
    public_key: Vec<u8>,
}

#[derive(sqlx::FromRow)]
struct TargetRow {
    application_id: i64,
    user_id: i64,
    expires_at: i64,
    invalidated_at: Option<i64>,
    network: Vec<u8>,
    prefix: u8,
}

impl PolicySnapshot {
    /// Load active devices and all submitted reports in one read transaction.
    pub async fn load(db: &mut SqliteConnection) -> Result<Self, sqlx::Error> {
        let mut tx = db.begin().await?;

        let device_rows: Vec<DeviceRow> = sqlx::query_as(
            "SELECT d.id, d.user_id, d.public_key
             FROM devices d
             JOIN users u ON u.id = d.user_id
             WHERE u.disabled_at IS NULL
               AND d.revoked_at IS NULL
               AND d.registered_at <= unixepoch()
               AND length(d.public_key) = 32
               AND NOT EXISTS (SELECT 1 FROM auth_mode WHERE issuer <> u.issuer)",
        )
        .fetch_all(&mut *tx)
        .await?;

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

        // Order newest submission first so the first matching report wins,
        // matching `outpost_gateway::check` (latest submission wins, no fallback).
        let target_rows: Vec<TargetRow> = sqlx::query_as(
            "SELECT a.id AS application_id, a.user_id, a.expires_at, a.invalidated_at,
                    t.network, t.prefix
             FROM applications a
             JOIN users u ON u.id = a.user_id
             JOIN application_targets t ON t.application_id = a.id
             WHERE u.disabled_at IS NULL
               AND a.submitted_at <= unixepoch()
               AND NOT EXISTS (SELECT 1 FROM auth_mode WHERE issuer <> u.issuer)
             ORDER BY a.user_id, a.submitted_at DESC, a.id DESC",
        )
        .fetch_all(&mut *tx)
        .await?;

        let minutes: u32 =
            sqlx::query_scalar("SELECT audit_minutes FROM console_settings WHERE id=1")
                .fetch_one(&mut *tx)
                .await?;
        let audit_window = std::num::NonZeroU32::new(minutes * 60);
        tx.commit().await?;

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

        Ok(Self {
            devices,
            reports,
            audit_window,
        })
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
