//! Read-only, point-in-time policy diagnostics for the local control database.
//! The caller supplies trusted identity IDs. This check does not authenticate a peer.
use outpost_protocol::parse_targets;
use serde::Serialize;
use sqlx::{Connection, SqliteConnection, sqlite::SqliteConnectOptions};
use std::{net::IpAddr, path::Path};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "action", rename_all = "lowercase")]
pub enum Decision {
    Allow {
        application_id: i64,
        expires_at: i64,
    },
    Deny {
        reason: Denial,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Denial {
    InvalidDestination,
    InactiveIdentity,
    NoApplication,
    Invalidated,
    Expired,
}

#[derive(sqlx::FromRow)]
struct Match {
    application_id: Option<i64>,
    expires_at: Option<i64>,
    invalidated_at: Option<i64>,
    checked_at: i64,
}

/// The database and clock must be trusted. Treat every error as a denial.
/// Recheck on each request, even before a previous decision's expiration time.
pub async fn check(
    database: &Path,
    user_id: i64,
    device_id: i64,
    destination: IpAddr,
) -> Result<Decision, sqlx::Error> {
    let invalid = Decision::Deny {
        reason: Denial::InvalidDestination,
    };
    let IpAddr::V4(ip) = destination else {
        return Ok(invalid);
    };
    if parse_targets(&format!("{ip}/32")).is_err() {
        return Ok(invalid);
    }

    let options = SqliteConnectOptions::new()
        .filename(database)
        .create_if_missing(false)
        .read_only(true);
    let mut db = SqliteConnection::connect_with(&options).await?;

    // One statement gives both identity and application checks the same snapshot.
    // Select the last submission *before* testing revocation or expiration. Otherwise
    // an older, broader application could silently regain the overlapping addresses.
    let matched = sqlx::query_as::<_, Match>(
        "SELECT a.id AS application_id, a.expires_at, a.invalidated_at, unixepoch() AS checked_at
         FROM users u JOIN devices d ON d.user_id = u.id
         LEFT JOIN applications a ON a.id = (
             SELECT r.id FROM applications r
             WHERE r.user_id = u.id AND r.submitted_at <= unixepoch()
               AND EXISTS (
                   SELECT 1 FROM application_targets t
                   WHERE t.application_id = r.id
                     AND t.prefix BETWEEN 24 AND 32
                     AND ?3 >= t.network AND ?3 < t.network + (1 << (32 - t.prefix))
               )
             ORDER BY r.submitted_at DESC, r.id DESC LIMIT 1
         )
         WHERE u.id = ?1 AND d.id = ?2 AND u.disabled_at IS NULL
           AND d.revoked_at IS NULL AND d.registered_at <= unixepoch()
           AND NOT EXISTS (SELECT 1 FROM auth_mode WHERE issuer <> u.issuer)",
    )
    .bind(user_id)
    .bind(device_id)
    .bind(i64::from(u32::from(ip)))
    .fetch_optional(&mut db)
    .await?;
    db.close().await?;

    let reason = match matched {
        None => Denial::InactiveIdentity,
        Some(Match {
            invalidated_at: Some(_),
            ..
        }) => Denial::Invalidated,
        Some(Match {
            application_id: Some(application_id),
            expires_at: Some(expires_at),
            checked_at,
            ..
        }) => {
            if expires_at > checked_at {
                return Ok(Decision::Allow {
                    application_id,
                    expires_at,
                });
            }
            Denial::Expired
        }
        Some(_) => Denial::NoApplication,
    };
    Ok(Decision::Deny { reason })
}
