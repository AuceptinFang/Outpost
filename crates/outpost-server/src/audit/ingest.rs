use super::Targets;
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use outpost_audit::{Action, BATCH_SIZE, Batch, MAX_FRAME};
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
    if let Some(dir) = std::env::var_os("OUTPOST_GATEWAY_SOCKET_DIR") {
        let dir = PathBuf::from(dir);
        ensure!(
            dir.is_absolute(),
            "gateway socket directory must be absolute"
        );
        let meta = fs::metadata(&dir)?;
        ensure!(
            meta.is_dir() && meta.mode() & 0o027 == 0,
            "unsafe gateway socket directory"
        );
        let group = Some(meta.gid());
        bind(pool.clone(), dir.join("outpost.policy.sock"), group, None)?;
        bind(pool, dir.join("outpost.audit.sock"), group, Some(targets))
    } else {
        bind(pool, path, None, Some(targets))
    }
}

fn bind(pool: SqlitePool, path: PathBuf, group: Option<u32>, audit: Option<Targets>) -> Result<()> {
    if let Ok(info) = fs::symlink_metadata(&path) {
        ensure!(info.file_type().is_socket(), "audit path occupied");
        match std::os::unix::net::UnixStream::connect(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => fs::remove_file(&path)?,
            _ => anyhow::bail!("audit socket in use"),
        }
    }
    let listener = UnixListener::bind(&path)?;
    let meta = fs::metadata(&path)?;
    let owner = meta.uid();
    ensure!(
        group.is_none_or(|gid| gid == meta.gid()),
        "unexpected gateway socket group"
    );
    fs::set_permissions(
        &path,
        fs::Permissions::from_mode(if group.is_some() { 0o660 } else { 0o600 }),
    )?;
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            };
            if !stream.peer_cred().is_ok_and(|peer| {
                peer.uid() == 0 || peer.uid() == owner || group == Some(peer.gid())
            }) {
                continue;
            }
            let serve = async {
                if let Some(targets) = audit {
                    receive(&pool, &mut stream, targets).await
                } else {
                    send_policy(&pool, &mut stream).await
                }
            };
            if !matches!(
                tokio::time::timeout(Duration::from_secs(5), serve).await,
                Ok(Ok(()))
            ) {
                eprintln!("gateway IPC failed on {}", path.display());
            }
        }
    });
    Ok(())
}

async fn send_policy(pool: &SqlitePool, stream: &mut UnixStream) -> Result<()> {
    use outpost_audit::policy::{GatewayPolicy, MAX_POLICY_BYTES};
    let policy = {
        let mut conn = pool.acquire().await?;
        GatewayPolicy::load(&mut conn).await?
    };
    let data = serde_json::to_vec(&policy)?;
    ensure!(data.len() <= MAX_POLICY_BYTES, "policy exceeds frame limit");
    stream.write_u32(data.len() as u32).await?;
    stream.write_all(&data).await?;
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

// Keep two gateway flush intervals open after the UTC window boundary.
// Late corrections to a sealed window share the next aligned cutoff.
fn sls_cutoff(start: i64, width: u32, received: i64) -> Result<i64> {
    const GRACE: i64 = 10;
    let width = i64::from(width);
    let latest = start.max(received - GRACE);
    (latest - latest % width)
        .checked_add(width + GRACE)
        .context("invalid audit timestamp")
}

async fn persist(pool: &SqlitePool, batch: Batch, targets: Targets) -> Result<()> {
    let mut batch_bytes = [0; 16];
    ensure!(
        batch.rows.len() <= BATCH_SIZE && hex::decode_to_slice(&batch.id, &mut batch_bytes).is_ok(),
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
    // Keep all 128 bits and the decimal row suffix. Only compact canonical
    // gateway IDs, since SQLite distinguishes mixed-case batch IDs.
    let sls_batch = if targets.sls && !batch.id.bytes().any(|c| c.is_ascii_uppercase()) {
        URL_SAFE_NO_PAD.encode(batch_bytes)
    } else {
        batch.id
    };
    let received: i64 = sqlx::query_scalar(
        "UPDATE audit_status SET gateway_seen=unixepoch(), dropped_packets=dropped_packets+?
         WHERE id=1 RETURNING gateway_seen",
    )
    .bind(i64::try_from(batch.dropped_packets)?)
    .fetch_one(&mut *tx)
    .await?;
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
        let packets = i64::try_from(row.packets)?;
        let bytes = i64::try_from(row.bytes)?;
        let start = i64::try_from(b.start)?;
        let flow_id: i64 = sqlx::query_scalar(
            "INSERT INTO audit_flows(window_start,window_seconds,user_id,dest_ip,action,packets,bytes)
             VALUES (?,?,?,?,?,?,?) ON CONFLICT(window_start,window_seconds,user_id,dest_ip,action)
             DO UPDATE SET packets=packets+excluded.packets, bytes=bytes+excluded.bytes,updated_at=unixepoch()
             RETURNING id",
        )
        .bind(start).bind(width).bind(b.user_id).bind(&ip).bind(action)
        .bind(packets).bind(bytes).fetch_one(&mut *tx).await?;
        if targets.sls {
            // Never merge historical local traffic or mutate a queued retry.
            // Keep the first batch's event ID and deadline until delivery.
            sqlx::query(
                "INSERT INTO audit_sls_pending(flow_id,event_id,due_at,packets,bytes)
                 VALUES (?,?,?,?,?)
                 ON CONFLICT(flow_id) DO UPDATE SET
                    packets=packets+excluded.packets, bytes=bytes+excluded.bytes",
            )
            .bind(flow_id)
            .bind(format!("flow-{sls_batch}-{i}"))
            .bind(sls_cutoff(start, width, received)?)
            .bind(packets)
            .bind(bytes)
            .execute(&mut *tx)
            .await?;
        }
    }
    tx.commit().await?;
    Ok(())
}

#[test]
fn sls_deadlines_follow_the_original_window_width() -> Result<()> {
    assert_eq!(sls_cutoff(1200, 1200, 1205)?, 2410);
    assert_eq!(sls_cutoff(1200, 1200, 2409)?, 2410);
    assert_eq!(sls_cutoff(1200, 1200, 2410)?, 3610);
    assert_eq!(sls_cutoff(1200, 1200, 3500)?, 3610);
    assert_eq!(sls_cutoff(1200, 60, 1205)?, 1270);
    assert!(sls_cutoff(i64::MAX, 1200, 1205).is_err());
    Ok(())
}
