//! Policy I/O, snapshot construction and destruction stay off the packet loop.
use anyhow::{Result, ensure};
use outpost_audit::policy::{Frame, GatewayPolicy, MAX_POLICY_BYTES, Scope, Upstream};
use outpost_gateway::policy::PolicySnapshot;
use sqlx::SqliteConnection;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    thread,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    sync::{mpsc, oneshot},
    time::{sleep, timeout},
};

pub(super) enum PolicySource {
    Local(SqliteConnection),
    Socket(PathBuf),
}

pub(super) struct Update {
    snapshot: Arc<PolicySnapshot>,
    applied: oneshot::Sender<()>,
}

impl Update {
    pub(super) fn into_parts(self) -> (Arc<PolicySnapshot>, oneshot::Sender<()>) {
        (self.snapshot, self.applied)
    }

    #[cfg(test)]
    fn apply(self, engine: &mut outpost_gateway::router::GatewayEngine) {
        engine.sync_shard(self.snapshot, |_| Some(0));
        let _ = self.applied.send(());
    }
}

async fn install(
    tx: &mpsc::Sender<Update>,
    master: &mut PolicySnapshot,
    scope: Scope,
    delta: PolicySnapshot,
) -> Result<()> {
    let retired = master.replace(scope, delta);
    drop(retired);
    let (applied, done) = oneshot::channel();
    tx.send(Update {
        snapshot: Arc::new(master.clone()),
        applied,
    })
    .await
    .map_err(|_| anyhow::anyhow!("gateway stopped"))?;
    done.await?;
    Ok(())
}

async fn read_frame(stream: &mut UnixStream) -> Result<Frame> {
    let len = stream.read_u32().await? as usize;
    ensure!(len <= MAX_POLICY_BYTES, "large policy frame");
    let mut buf = vec![0; len];
    stream.read_exact(&mut buf).await?;
    Ok(serde_json::from_slice(&buf)?)
}

async fn send_message(stream: &mut UnixStream, message: Upstream) -> Result<()> {
    let bytes = serde_json::to_vec(&message)?;
    stream.write_u32(bytes.len() as u32).await?;
    stream.write_all(&bytes).await?;
    Ok(())
}

async fn connected(
    path: &Path,
    tx: &mpsc::Sender<Update>,
    master: &mut PolicySnapshot,
    known: &mut Vec<(i64, i64, i64)>,
) -> Result<()> {
    let mut stream = UnixStream::connect(path).await?;
    send_message(
        &mut stream,
        Upstream::Resume {
            devices: known.clone(),
        },
    )
    .await?;
    let mut full = false;
    let resuming = !known.is_empty();
    let mut version = 0;
    loop {
        let mut part = 0;
        let mut policy = GatewayPolicy::default();
        let mut header = None;
        let (next, scope) = loop {
            let frame = timeout(Duration::from_secs(60), read_frame(&mut stream)).await??;
            let current = (frame.version, frame.scope);
            ensure!(
                frame.part == part && *header.get_or_insert(current) == current,
                "inconsistent policy parts"
            );
            ensure!(
                frame.version == version + 1 || (version > 0 && frame.version == version),
                "policy version gap"
            );
            ensure!(
                full || frame.scope == Scope::Full
                    || (resuming && matches!(frame.scope, Scope::User(_))),
                "expected initial policy"
            );
            policy.device_rows.extend(frame.device_rows);
            policy.target_rows.extend(frame.target_rows);
            policy.audit_window = frame.audit_window;
            if !frame.more {
                break current;
            }
            part += 1;
        };
        if next != version {
            match scope {
                Scope::Full => {
                    known.clear();
                    full = true;
                }
                Scope::User(id) => known.retain(|d| d.1 != id),
                Scope::Device(id) => known.retain(|d| d.0 != id),
                _ => {}
            }
            known.extend(
                policy
                    .device_rows
                    .iter()
                    .map(|d| (d.id, d.user_id, d.policy_revision)),
            );
            if scope != Scope::Heartbeat {
                install(tx, master, scope, PolicySnapshot::from_policy(policy)).await?;
            }
            version = next;
        }
        send_message(&mut stream, Upstream::Ack { version }).await?;
    }
}

async fn run(mut source: PolicySource, tx: &mpsc::Sender<Update>) -> Result<()> {
    let mut master = PolicySnapshot::default();
    let mut known = Vec::new();
    let mut last_log: Option<std::time::Instant> = None;
    match &mut source {
        PolicySource::Socket(path) => loop {
            if let Err(err) = connected(path, tx, &mut master, &mut known).await
                && last_log.is_none_or(|t| t.elapsed() >= Duration::from_secs(30))
            {
                eprintln!("policy stream disconnected, keeping current policy: {err}");
                last_log = Some(std::time::Instant::now());
            }
            sleep(Duration::from_millis(50)).await;
        },
        // Standalone installations use one read-only connection. Only reload
        // on a change committed by another connection; retry failed reads.
        PolicySource::Local(db) => {
            let mut previous = None;
            loop {
                let refresh = async {
                    let version: i64 = sqlx::query_scalar("PRAGMA data_version")
                        .fetch_one(&mut *db)
                        .await?;
                    if previous != Some(version) {
                        install(
                            tx,
                            &mut master,
                            Scope::Full,
                            PolicySnapshot::load(db).await?,
                        )
                        .await?;
                        previous = Some(version);
                    }
                    Ok::<_, anyhow::Error>(())
                };
                if let Err(err) = refresh.await {
                    eprintln!("policy read failed, keeping current policy: {err}");
                }
                sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

pub(super) fn policy_worker(source: PolicySource) -> Result<mpsc::Receiver<Update>> {
    let (tx, rx) = mpsc::channel(1);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    thread::Builder::new()
        .name("gateway-policy".into())
        .spawn(move || {
            runtime.block_on(async {
                tokio::select! {
                    _ = tx.closed() => (),
                    _ = run(source, &tx) => (),
                }
            });
        })?;
    Ok(rx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use boringtun::x25519::StaticSecret;
    use outpost_audit::policy::DeviceRow;
    use outpost_gateway::router::GatewayEngine;
    use sqlx::{Connection, sqlite::SqliteConnectOptions};
    use tokio::net::UnixListener;

    async fn send(stream: &mut UnixStream, frame: &Frame) -> Result<()> {
        let bytes = serde_json::to_vec(frame)?;
        stream.write_u32(bytes.len() as u32).await?;
        stream.write_all(&bytes).await?;
        Ok(())
    }

    async fn message(stream: &mut UnixStream) -> Result<Upstream> {
        let mut buf = vec![0; stream.read_u32().await? as usize];
        stream.read_exact(&mut buf).await?;
        Ok(serde_json::from_slice(&buf)?)
    }
    async fn expect_ack(stream: &mut UnixStream, expected: u64) -> Result<()> {
        let Upstream::Ack { version } = message(stream).await? else {
            panic!("expected ACK")
        };
        assert_eq!(version, expected);
        Ok(())
    }

    #[tokio::test]
    async fn atomic_install_then_ack_and_resync() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("ipc");
        let listener = UnixListener::bind(&path)?;
        let mut updates = policy_worker(PolicySource::Socket(path))?;
        let mut engine = GatewayEngine::new(StaticSecret::from([3; 32]));
        timeout(Duration::from_secs(5), async {
            let (mut stream, _) = listener.accept().await?;
            assert!(matches!(
                message(&mut stream).await?,
                Upstream::Resume { devices } if devices.is_empty()
            ));
            let mut frame = GatewayPolicy::default()
                .frames(1, Scope::Full)
                .next()
                .unwrap();
            frame.device_rows.push(DeviceRow {
                id: 1,
                user_id: 1,
                policy_revision: 7,
                public_key: vec![9; 32],
            });
            send(&mut stream, &frame).await?;
            let update = updates.recv().await.unwrap();
            assert!(
                timeout(Duration::from_millis(20), stream.read_u32())
                    .await
                    .is_err()
            );
            update.apply(&mut engine);
            expect_ack(&mut stream, 1).await?;
            assert_eq!(engine.peer_count(), 1);

            send(&mut stream, &frame).await?;
            expect_ack(&mut stream, 1).await?;
            assert!(updates.try_recv().is_err());
            frame.device_rows.clear();
            frame.version = 3;
            send(&mut stream, &frame).await?;
            let (mut retry, _) = listener.accept().await?;
            assert!(matches!(
                message(&mut retry).await?,
                Upstream::Resume { devices } if devices == vec![(1, 1, 7)]
            ));
            frame.version = 1;
            frame.more = true;
            send(&mut retry, &frame).await?;
            drop(retry);
            let (mut fresh, _) = listener.accept().await?;
            assert!(matches!(
                message(&mut fresh).await?,
                Upstream::Resume { devices } if devices == vec![(1, 1, 7)]
            ));
            assert!(updates.try_recv().is_err());
            assert_eq!(engine.peer_count(), 1);
            frame.more = false;
            send(&mut fresh, &frame).await?;
            updates.recv().await.unwrap().apply(&mut engine);
            expect_ack(&mut fresh, 1).await?;
            assert_eq!(engine.peer_count(), 0);
            Ok::<_, anyhow::Error>(())
        })
        .await?
    }

    #[tokio::test]
    async fn standalone_only_installs_successful_changes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let opt = SqliteConnectOptions::new()
            .filename(dir.path().join("policy.db"))
            .create_if_missing(true);
        let mut db = SqliteConnection::connect_with(&opt).await?;
        sqlx::migrate!("../outpost-server/migrations")
            .run(&mut db)
            .await?;
        sqlx::raw_sql(
            "INSERT INTO users(id,issuer,subject) VALUES(1,'x','y');
          INSERT INTO devices(id,user_id,public_key,registered_at) VALUES(1,1,randomblob(32),1)",
        )
        .execute(&mut db)
        .await?;
        let read =
            SqliteConnection::connect_with(&opt.create_if_missing(false).read_only(true)).await?;
        let mut updates = policy_worker(PolicySource::Local(read))?;
        let mut engine = GatewayEngine::new(StaticSecret::from([3; 32]));
        timeout(Duration::from_secs(2), updates.recv())
            .await?
            .unwrap()
            .apply(&mut engine);
        assert_eq!(engine.peer_count(), 1);
        assert!(
            timeout(Duration::from_millis(200), updates.recv())
                .await
                .is_err()
        );
        sqlx::query("ALTER TABLE applications RENAME TO broken")
            .execute(&mut db)
            .await?;
        assert!(
            timeout(Duration::from_millis(250), updates.recv())
                .await
                .is_err()
        );
        assert_eq!(engine.peer_count(), 1);
        sqlx::raw_sql(
            "UPDATE users SET disabled_at=unixepoch(); ALTER TABLE broken RENAME TO applications",
        )
        .execute(&mut db)
        .await?;
        timeout(Duration::from_secs(2), updates.recv())
            .await?
            .unwrap()
            .apply(&mut engine);
        assert_eq!(engine.peer_count(), 0);
        Ok(())
    }
}
