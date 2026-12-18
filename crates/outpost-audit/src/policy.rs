//! Minimal gateway view. Do not include session data, login identities or reasons.
use serde::{Deserialize, Serialize};
use sqlx::{Connection, SqliteConnection};

pub const MAX_POLICY_BYTES: usize = 64 * 1024 * 1024;

#[derive(sqlx::FromRow, Serialize, Deserialize)]
pub struct DeviceRow {
    pub id: i64,
    pub user_id: i64,
    pub public_key: Vec<u8>,
}

#[derive(sqlx::FromRow, Serialize, Deserialize)]
pub struct TargetRow {
    pub application_id: i64,
    pub user_id: i64,
    pub expires_at: i64,
    pub invalidated_at: Option<i64>,
    pub network: Vec<u8>,
    pub prefix: u8,
}

#[derive(Serialize, Deserialize)]
pub struct GatewayPolicy {
    pub device_rows: Vec<DeviceRow>,
    pub target_rows: Vec<TargetRow>,
    pub audit_window: Option<std::num::NonZeroU32>,
}

impl GatewayPolicy {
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

        // Order newest submission first so the first matching report wins,
        // matching `outpost_gateway::check` (latest submission wins, no fallback).
        let target_rows: Vec<TargetRow> = sqlx::query_as(
            "SELECT a.id AS application_id, a.user_id, a.expires_at, a.invalidated_at,
                    t.network, t.prefix
             FROM applications a INDEXED BY applications_by_submission
             JOIN users u ON u.id = a.user_id
             JOIN application_targets t ON t.application_id = a.id
             WHERE u.disabled_at IS NULL
               AND a.submitted_at <= unixepoch() AND a.submitted_at > unixepoch()-86400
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

        Ok(Self {
            device_rows,
            target_rows,
            audit_window,
        })
    }
}
