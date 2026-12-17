use super::{Targets, enqueue};
use anyhow::{Result, ensure};
use outpost_audit::{Action, BATCH_SIZE, Batch, MAX_FRAME};
use serde_json::json;
use sqlx::SqlitePool;
use std::{
    fs,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::PathBuf,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
};

pub(super) fn listen(pool: SqlitePool, path: PathBuf, targets: Targets) -> Result<()> {
    if let Ok(info) = fs::symlink_metadata(&path) {
        ensure!(info.file_type().is_socket(), "audit path occupied");
        match std::os::unix::net::UnixStream::connect(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => fs::remove_file(&path)?,
            _ => anyhow::bail!("audit socket in use"),
        }
    }
    let listener = UnixListener::bind(&path)?;
    let owner = fs::metadata(&path)?.uid();
    // A capability-limited root gateway cannot override Unix socket write permissions.
    // Authenticate via kernel peer credentials before reading any client bytes.
    #[cfg(target_os = "linux")]
    fs::set_permissions(&path, fs::Permissions::from_mode(0o666))?;
    #[cfg(not(target_os = "linux"))]
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            };
            if !stream
                .peer_cred()
                .is_ok_and(|peer| peer.uid() == 0 || peer.uid() == owner)
            {
                continue;
            }
            if !matches!(
                tokio::time::timeout(Duration::from_secs(5), receive(&pool, &mut stream, targets))
                    .await,
                Ok(Ok(()))
            ) {
                eprintln!("audit: gateway batch not acknowledged");
            }
        }
    });
    Ok(())
}

async fn receive(pool: &SqlitePool, stream: &mut UnixStream, targets: Targets) -> Result<()> {
    let len = stream.read_u32().await? as usize;
    ensure!(len <= MAX_FRAME, "large audit frame");
    let mut body = vec![0; len];
    stream.read_exact(&mut body).await?;
    persist(pool, serde_json::from_slice(&body)?, targets).await?;
    stream.write_u8(1).await?;
    Ok(())
}

async fn persist(pool: &SqlitePool, batch: Batch, targets: Targets) -> Result<()> {
    ensure!(
        batch.id.len() == 32
            && batch.id.bytes().all(|c| c.is_ascii_hexdigit())
            && batch.rows.len() <= BATCH_SIZE,
        "invalid batch"
    );
    if batch.rows.is_empty() && batch.dropped_packets == 0 {
        sqlx::query("UPDATE audit_status SET gateway_seen=unixepoch() WHERE id=1")
            .execute(pool)
            .await?;
        return Ok(());
    }
    let mut tx = pool.begin().await?;
    let fresh = sqlx::query("INSERT INTO audit_batches(id) VALUES (?) ON CONFLICT DO NOTHING")
        .bind(&batch.id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if fresh == 0 {
        return Ok(());
    }
    sqlx::query("UPDATE audit_status SET gateway_seen=unixepoch(), dropped_packets=dropped_packets+? WHERE id=1")
        .bind(i64::try_from(batch.dropped_packets)?).execute(&mut *tx).await?;
    for (i, row) in batch.rows.into_iter().enumerate() {
        let b = row.bucket;
        let width = b.seconds.get();
        ensure!(
            (60..=86400).contains(&width)
                && width % 60 == 0
                && b.start % u64::from(width) == 0
                && b.destination.is_ipv4()
                && row.packets > 0,
            "invalid flow"
        );
        let action = match b.action {
            Action::Allow => "allow",
            Action::Deny => "deny",
        };
        let ip = b.destination.to_string();
        sqlx::query("INSERT INTO audit_flows(window_start,window_seconds,user_id,dest_ip,action,packets,bytes)
            VALUES (?,?,?,?,?,?,?) ON CONFLICT(window_start,window_seconds,user_id,dest_ip,action)
            DO UPDATE SET packets=packets+excluded.packets, bytes=bytes+excluded.bytes,updated_at=unixepoch()")
            .bind(i64::try_from(b.start)?).bind(width).bind(b.user_id).bind(&ip).bind(action)
            .bind(i64::try_from(row.packets)?).bind(i64::try_from(row.bytes)?).execute(&mut *tx).await?;
        if targets.sls {
            enqueue(
                &mut tx,
                "sls",
                &json!({"event_id":format!("flow-{}-{i}",batch.id),"event":"traffic.delta",
                "window_start":b.start,"window_seconds":width,"user_id":b.user_id,"dest_ip":ip,
                "action":action,"packets":row.packets,"bytes":row.bytes}),
            )
            .await?;
        }
    }
    tx.commit().await?;
    Ok(())
}
