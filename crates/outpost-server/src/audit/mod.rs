//! Audit snapshots, local aggregation and transactional delivery.
mod delivery;
#[cfg(unix)]
mod ingest;
#[cfg(unix)]
mod policy;
use crate::{
    auth::Viewer,
    console::{Api, Error},
};
use axum::{
    Extension, Json,
    extract::{Query, State},
    http::StatusCode,
};
use outpost_protocol::Range;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{FromRow, SqliteConnection, SqlitePool};
use std::{path::Path, time::Duration};

#[derive(Clone, Copy, Serialize)]
pub struct Targets {
    webhook: bool,
    sls: bool,
}

pub fn start(
    pool: &SqlitePool,
    db: &Path,
    changes: crate::devices::Changes,
) -> anyhow::Result<Targets> {
    let targets = delivery::start(pool)?;
    #[cfg(unix)]
    ingest::listen(
        pool.clone(),
        db.with_extension("audit.sock"),
        targets,
        changes,
    )?;
    let pool = pool.clone();
    tokio::spawn(async move {
        loop {
            for q in [
                "DELETE FROM audit_batches WHERE received_at < unixepoch()-86400",
                "DELETE FROM audit_flows WHERE updated_at < unixepoch()-604800",
                "DELETE FROM audit_outbox WHERE created_at < unixepoch()-604800",
            ] {
                match sqlx::query(q).execute(&pool).await {
                    Err(_) => eprintln!("audit cleanup failed"),
                    Ok(done) if q.contains("outbox") && done.rows_affected() > 0 => {
                        eprintln!("audit: {} undelivered events expired", done.rows_affected())
                    }
                    _ => (),
                }
            }
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });
    Ok(targets)
}

async fn enqueue(
    db: &mut SqliteConnection,
    sink: &str,
    event_id: &str,
    event: &Value,
) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO audit_outbox(sink,event_id,payload) VALUES (?,?,?)")
        .bind(sink)
        .bind(event_id)
        .bind(event.to_string())
        .execute(db)
        .await?;
    Ok(())
}

/// Capture the state at submission/revocation in the caller's transaction.
/// A subsequent revocation cannot change a pending submission's payload.
pub async fn report(
    db: &mut SqliteConnection,
    targets: Targets,
    id: i64,
    actor_id: i64,
    action: &str,
) -> Api<()> {
    if !targets.webhook && !targets.sls {
        return Ok(());
    }
    type SavedReport = (
        i64,
        String,
        Option<String>,
        String,
        String,
        i64,
        i64,
        Option<i64>,
    );
    let (user_id, subject, username, reason, agreement, submitted_at, expires_at, invalidated_at): SavedReport =
        sqlx::query_as("SELECT a.user_id,u.subject,u.username,a.reason,a.agreement_version,a.submitted_at,a.expires_at,a.invalidated_at
                        FROM applications a JOIN users u ON a.user_id=u.id WHERE a.id=?")
            .bind(id).fetch_one(&mut *db).await?;
    let rows: Vec<(Vec<u8>, u8)> = sqlx::query_as(
        "SELECT network,prefix FROM application_targets WHERE application_id=? ORDER BY network,prefix",
    )
        .bind(id).fetch_all(&mut *db).await?;
    let mut blocks = Vec::new();
    for (network, prefix) in rows {
        let block = Range::from_bytes(&network, prefix).ok_or(Error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalidStoredTarget",
        ))?;
        blocks.push(block.net().to_string());
    }
    let hosts: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT name FROM application_hosts WHERE application_id=? ORDER BY name",
    )
    .bind(id)
    .fetch_all(&mut *db)
    .await?;
    let event_id = format!("application-{id}-{action}");
    let event = json!({"event":format!("application.{action}"),
        "occurred_at":invalidated_at.unwrap_or(submitted_at),"application_id":id,"user_id":user_id,"actor_id":actor_id,
        "subject":subject,"username":username,"reason":reason,"targets":blocks,"hosts":hosts,"agreement_version":agreement,
        "submitted_at":submitted_at,"expires_at":expires_at,"invalidated_at":invalidated_at});
    if targets.webhook {
        enqueue(db, "webhook", &event_id, &event).await?;
    }
    if targets.sls {
        enqueue(db, "sls", &event_id, &event).await?;
    }
    Ok(())
}

#[derive(Serialize, FromRow)]
struct Flow {
    id: i64,
    window_start: i64,
    window_seconds: i64,
    user_id: i64,
    dest_ip: String,
    action: String,
    packets: i64,
    bytes: i64,
}

#[derive(Deserialize)]
pub struct Filter {
    user_id: Option<i64>,
    dest_ip: Option<std::net::Ipv4Addr>,
    action: Option<String>,
}

pub async fn list(
    Extension(viewer): Extension<Viewer>,
    Extension(targets): Extension<Targets>,
    State(pool): State<SqlitePool>,
    Query(filter): Query<Filter>,
) -> Api<Json<Value>> {
    if !viewer.admin {
        return Err(Error(StatusCode::FORBIDDEN, "forbidden"));
    }
    if !matches!(filter.action.as_deref(), None | Some("allow" | "deny")) {
        return Err(Error(StatusCode::BAD_REQUEST, "invalidAction"));
    }
    let flows = sqlx::query_as::<_, Flow>(
        "SELECT * FROM audit_flows
        WHERE (?1 IS NULL OR user_id=?1) AND (?2 IS NULL OR dest_ip=?2) AND (?3 IS NULL OR action=?3)
        ORDER BY updated_at DESC,id DESC LIMIT 200",
    )
        .bind(filter.user_id).bind(filter.dest_ip.map(|ip|ip.to_string())).bind(filter.action)
        .fetch_all(&pool).await?;
    let (seen, dropped): (Option<i64>, i64) =
        sqlx::query_as("SELECT gateway_seen,dropped_packets FROM audit_status WHERE id=1")
            .fetch_one(&pool)
            .await?;
    let (pending, retrying): (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*) + (SELECT COUNT(*) FROM audit_sls_pending), COUNT(last_error)
         FROM audit_outbox",
    )
    .fetch_one(&pool)
    .await?;
    Ok(Json(json!({
        "flows":flows, "targets":targets, "pending":pending, "retrying":retrying,
        "gateway_seen":seen, "dropped_packets":dropped
    })))
}
