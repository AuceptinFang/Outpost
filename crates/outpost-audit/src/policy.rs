//! Local policy stream. Only fields needed for forwarding cross the socket.
use serde::{Deserialize, Serialize};
use sqlx::{Connection, SqliteConnection};
use std::num::NonZeroU32;

/// Limit each frame, not the size of a snapshot.
pub const MAX_POLICY_BYTES: usize = 64 * 1024 * 1024;
pub const FRAME_ROWS: usize = 4096;

#[derive(sqlx::FromRow, Serialize, Deserialize)]
pub struct DeviceRow {
    pub id: i64,
    pub user_id: i64,
    pub public_key: Vec<u8>,
    pub policy_revision: i64,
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

/// Each update replaces everything within its scope. An empty set removes it.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    Full,
    User(i64),
    Device(i64),
    Settings,
    Heartbeat,
}

/// Versions start at one on each connection. Apply only after the last part.
#[derive(Serialize, Deserialize)]
pub struct Frame {
    pub version: u64,
    pub part: u32,
    pub more: bool,
    pub scope: Scope,
    pub device_rows: Vec<DeviceRow>,
    pub target_rows: Vec<TargetRow>,
    pub audit_window: Option<NonZeroU32>,
}

/// Upstream messages are tagged so future audit traffic can share the stream.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Upstream {
    /// Previously installed (device, owner, policy revision) tuples. A hint
    /// for ordering catch-up only. A full replacement always follows.
    Resume {
        devices: Vec<(i64, i64, i64)>,
    },
    Ack {
        version: u64,
    },
}

#[derive(Default, Serialize, Deserialize)]
pub struct GatewayPolicy {
    pub device_rows: Vec<DeviceRow>,
    pub target_rows: Vec<TargetRow>,
    pub audit_window: Option<NonZeroU32>,
}

impl GatewayPolicy {
    pub async fn load(db: &mut SqliteConnection) -> Result<Self, sqlx::Error> {
        Self::load_scope(db, Scope::Full).await
    }

    pub async fn devices(
        db: &mut SqliteConnection,
        scope: Scope,
    ) -> Result<Vec<DeviceRow>, sqlx::Error> {
        let mut query = sqlx::QueryBuilder::new(
            "SELECT d.id, d.user_id, d.public_key, u.policy_revision FROM devices d
                 JOIN users u ON u.id=d.user_id
                 WHERE u.disabled_at IS NULL AND d.revoked_at IS NULL
                   AND d.registered_at<=unixepoch() AND length(d.public_key)=32
                   AND NOT EXISTS (SELECT 1 FROM auth_mode WHERE issuer<>u.issuer)",
        );
        match scope {
            Scope::User(id) => {
                query.push(" AND d.user_id=").push_bind(id);
            }
            Scope::Device(id) => {
                query.push(" AND d.id=").push_bind(id);
            }
            _ => {}
        }
        query.build_query_as().fetch_all(db).await
    }

    pub async fn load_scope(db: &mut SqliteConnection, scope: Scope) -> Result<Self, sqlx::Error> {
        let mut result = Self::default();
        if scope == Scope::Heartbeat {
            return Ok(result);
        }
        let mut tx = db.begin().await?;
        if scope != Scope::Settings {
            result.device_rows = Self::devices(&mut tx, scope).await?;
        }
        if matches!(scope, Scope::Full | Scope::User(_)) {
            // Keep expired and invalidated overlays. Only the newest matching
            // submission may grant access, even when an older one lives longer.
            let mut query = sqlx::QueryBuilder::new(
                "SELECT a.id AS application_id,a.user_id,a.expires_at,a.invalidated_at,
                        t.network,t.prefix FROM applications a ",
            );
            query.push(match scope {
                Scope::Full => "INDEXED BY applications_by_submission ",
                _ => "INDEXED BY applications_by_user ",
            });
            query.push(
                "JOIN users u ON u.id=a.user_id
                 JOIN application_targets t ON t.application_id=a.id
                 WHERE u.disabled_at IS NULL
                   AND a.submitted_at<=unixepoch() AND a.submitted_at>unixepoch()-86400
                   AND NOT EXISTS (SELECT 1 FROM auth_mode WHERE issuer<>u.issuer)",
            );
            if let Scope::User(id) = scope {
                query.push(" AND a.user_id=").push_bind(id);
            }
            query.push(" ORDER BY a.submitted_at DESC, a.id DESC");
            result.target_rows = query.build_query_as().fetch_all(&mut *tx).await?;
        }
        if matches!(scope, Scope::Full | Scope::Settings) {
            let minutes: u32 =
                sqlx::query_scalar("SELECT audit_minutes FROM console_settings WHERE id=1")
                    .fetch_one(&mut *tx)
                    .await?;
            result.audit_window = NonZeroU32::new(minutes * 60);
        }
        tx.commit().await?;
        Ok(result)
    }

    pub fn frames(self, version: u64, scope: Scope) -> impl Iterator<Item = Frame> {
        let mut devices = self.device_rows.into_iter();
        let mut targets = self.target_rows.into_iter();
        let mut part = 0;
        std::iter::from_fn(move || {
            if part != 0 && devices.len() == 0 && targets.len() == 0 {
                return None;
            }
            let device_rows = devices.by_ref().take(FRAME_ROWS).collect::<Vec<_>>();
            let target_rows = targets
                .by_ref()
                .take(FRAME_ROWS - device_rows.len())
                .collect();
            let more = devices.len() != 0 || targets.len() != 0;
            let frame = Frame {
                version,
                scope,
                part,
                more,
                device_rows,
                target_rows,
                audit_window: self.audit_window,
            };
            part += 1;
            Some(frame)
        })
    }
}
