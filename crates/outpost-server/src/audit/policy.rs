//! One consistent initial image, then one acknowledged replacement at a time.
use crate::devices::Change;
use anyhow::{Result, ensure};
use outpost_audit::policy::{GatewayPolicy, MAX_POLICY_BYTES, Scope, Upstream};
use sqlx::{Connection, SqliteConnection, sqlite::SqliteConnectOptions};
use std::{
    collections::{BTreeSet, HashSet},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
    sync::broadcast::{Receiver, error::RecvError},
    time::{sleep, timeout},
};

const RETRY: Duration = Duration::from_secs(2);
const HEARTBEAT: Duration = Duration::from_secs(10);

pub(super) async fn serve(
    options: &SqliteConnectOptions,
    mut stream: UnixStream,
    mut changes: Receiver<Change>,
) -> Result<()> {
    // Subscribe before reading. A commit during a full load queues its own
    // replacement. No connection from the HTTP pool is held by this stream.
    let options = options.clone().create_if_missing(false).read_only(true);
    let mut db = SqliteConnection::connect_with(&options).await?;
    let (read, mut write) = stream.split();
    let mut read = BufReader::new(read);
    let Upstream::Resume { devices } = timeout(
        Duration::from_secs(5),
        read_message(&mut read, 4 * 1024 * 1024),
    )
    .await??
    else {
        anyhow::bail!("expected policy resume")
    };
    // Prioritize missed revocations over building a potentially large full image.
    let mut changed = BTreeSet::new();
    if !devices.is_empty() {
        let current: HashSet<_> = GatewayPolicy::devices(&mut db, Scope::Full)
            .await?
            .into_iter()
            .map(|d| (d.id, d.user_id, d.policy_revision))
            .collect();
        for device in devices {
            if !current.contains(&device) {
                changed.insert(device.1);
            }
        }
    }
    let mut initial = changed.into_iter().map(Scope::User).chain([Scope::Full]);
    let mut version = 0;
    let mut scope = initial.next().unwrap();
    loop {
        version += 1;
        let policy = GatewayPolicy::load_scope(&mut db, scope).await?;
        // Keep exactly this version until ACK, including across lost ACKs.
        let mut frames = Vec::new();
        for frame in policy.frames(version, scope) {
            let data = serde_json::to_vec(&frame)?;
            ensure!(data.len() <= MAX_POLICY_BYTES, "large policy frame");
            frames.push(data);
            tokio::task::yield_now().await;
        }
        {
            let ack = async {
                loop {
                    let received = read_ack(&mut read).await?;
                    ensure!(received <= version, "future policy ACK");
                    if received == version {
                        return Ok::<_, anyhow::Error>(());
                    }
                }
            };
            tokio::pin!(ack);
            loop {
                for frame in &frames {
                    timeout(Duration::from_secs(30), async {
                        write.write_u32(frame.len() as u32).await?;
                        write.write_all(frame).await
                    })
                    .await??;
                }
                // Poll the same read future after a timeout to preserve partial ACKs.
                if let Ok(result) = timeout(RETRY, &mut ack).await {
                    result?;
                    break;
                }
            }
        }
        drop(frames);
        if let Some(next) = initial.next() {
            scope = next;
            continue;
        }
        scope = loop {
            tokio::select! {
                event = changes.recv() => break match event {
                    Ok(Change::User(id)) => Scope::User(id),
                    Ok(Change::Device(id)) => Scope::Device(id),
                    Ok(Change::Settings) => Scope::Settings,
                    Ok(Change::Shutdown) | Err(RecvError::Closed) => return Ok(()),
                    Err(RecvError::Lagged(_)) => {
                        changes = changes.resubscribe();
                        Scope::Full
                    }
                },
                data = read.fill_buf() => {
                    if data?.is_empty() { return Ok(()); }
                    // A late ACK for a retry can arrive after the original.
                    ensure!(read_ack(&mut read).await? <= version, "future policy ACK");
                }
                _ = sleep(HEARTBEAT) => break Scope::Heartbeat,
            }
        };
    }
}

async fn read_ack(reader: &mut (impl AsyncReadExt + Unpin)) -> Result<u64> {
    match read_message(reader, 256).await? {
        Upstream::Ack { version } => Ok(version),
        _ => anyhow::bail!("expected policy ACK"),
    }
}

async fn read_message(reader: &mut (impl AsyncReadExt + Unpin), max: usize) -> Result<Upstream> {
    let len = reader.read_u32().await? as usize;
    ensure!(len <= max, "large policy message");
    let mut data = vec![0; len];
    reader.read_exact(&mut data).await?;
    Ok(serde_json::from_slice(&data)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use outpost_audit::policy::Frame;
    use tokio::sync::broadcast;

    async fn read(socket: &mut UnixStream, version: u64, scope: Scope) -> Result<Frame> {
        let mut data = vec![0; socket.read_u32().await? as usize];
        socket.read_exact(&mut data).await?;
        let frame: Frame = serde_json::from_slice(&data)?;
        assert_eq!((frame.version, frame.scope), (version, scope));
        Ok(frame)
    }

    async fn ack(socket: &mut UnixStream, version: u64) -> Result<()> {
        let data = serde_json::to_vec(&Upstream::Ack { version })?;
        socket.write_u32(data.len() as u32).await?;
        socket.write_all(&data).await?;
        Ok(())
    }

    #[tokio::test]
    async fn reconnect_prioritizes_changed_account_then_always_sends_full() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let pool = crate::db::open(&dir.path().join("db")).await?;
        sqlx::raw_sql("INSERT INTO users(id,issuer,subject) VALUES(1,'lab','a'),(2,'lab','b');
          INSERT INTO devices(id,user_id,public_key,registered_at) VALUES(1,1,randomblob(32),1),(2,2,randomblob(32),1);
          INSERT INTO applications(id,user_id,reason,agreement_version,accepted_at,submitted_at,expires_at)
            VALUES(1,2,'lab','v1',unixepoch(),unixepoch(),unixepoch()+600);
          UPDATE applications SET invalidated_at=unixepoch() WHERE id=1;").execute(&pool).await?;
        let (changes, rx) = broadcast::channel(2);
        let (server, mut socket) = UnixStream::pair()?;
        let options = pool.connect_options();
        let task = tokio::spawn(async move { serve(&options, server, rx).await });
        timeout(Duration::from_secs(3), async {
            let hello = serde_json::to_vec(&Upstream::Resume {
                devices: vec![(1, 1, 0), (2, 2, 1)],
            })?;
            socket.write_u32(hello.len() as u32).await?;
            socket.write_all(&hello).await?;
            let update = read(&mut socket, 1, Scope::User(2)).await?;
            assert_eq!(update.device_rows[0].policy_revision, 2);
            ack(&mut socket, 1).await?;
            assert_eq!(
                read(&mut socket, 2, Scope::Full).await?.device_rows.len(),
                2
            );
            ack(&mut socket, 2).await?;
            changes.send(Change::Shutdown)?;
            task.await?
        })
        .await?
    }

    #[tokio::test]
    async fn retry_lag_and_scoped_updates() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let pool = crate::db::open(&dir.path().join("db")).await?;
        sqlx::raw_sql("INSERT INTO users(id,issuer,subject) VALUES(1,'lab','a'),(2,'lab','b');
          INSERT INTO devices(id,user_id,public_key,registered_at) VALUES(1,1,randomblob(32),1),(2,2,randomblob(32),1)")
          .execute(&pool).await?;
        let (changes, rx) = broadcast::channel(2);
        let (server, mut socket) = UnixStream::pair()?;
        let options = pool.connect_options();
        let hello = serde_json::to_vec(&Upstream::Resume { devices: vec![] })?;
        socket.write_u32(hello.len() as u32).await?;
        socket.write_all(&hello).await?;
        let task = tokio::spawn(async move { serve(&options, server, rx).await });
        timeout(Duration::from_secs(6), async {
            assert_eq!(
                read(&mut socket, 1, Scope::Full).await?.device_rows.len(),
                2
            );
            for _ in 0..3 {
                changes.send(Change::Settings)?;
            }
            read(&mut socket, 1, Scope::Full).await?;
            ack(&mut socket, 1).await?;
            read(&mut socket, 2, Scope::Full).await?;
            ack(&mut socket, 2).await?;
            changes.send(Change::User(1))?;
            let user = read(&mut socket, 3, Scope::User(1)).await?;
            assert_eq!(user.device_rows.len(), 1);
            assert_eq!(user.device_rows[0].id, 1);
            ack(&mut socket, 3).await?;
            sqlx::query("UPDATE devices SET revoked_at=unixepoch() WHERE id=2")
                .execute(&pool)
                .await?;
            changes.send(Change::Device(2))?;
            assert!(
                read(&mut socket, 4, Scope::Device(2))
                    .await?
                    .device_rows
                    .is_empty()
            );
            ack(&mut socket, 4).await?;
            sqlx::query("UPDATE users SET disabled_at=unixepoch() WHERE id=1")
                .execute(&pool)
                .await?;
            changes.send(Change::User(1))?;
            assert!(
                read(&mut socket, 5, Scope::User(1))
                    .await?
                    .device_rows
                    .is_empty()
            );
            ack(&mut socket, 5).await?;
            changes.send(Change::Settings)?;
            let settings = read(&mut socket, 6, Scope::Settings).await?;
            assert!(settings.audit_window.is_some());
            ack(&mut socket, 6).await?;
            changes.send(Change::Shutdown)?;
            task.await?
        })
        .await?
    }
}
