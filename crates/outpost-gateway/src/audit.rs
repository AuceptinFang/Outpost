//! Isolate local audit delivery from packet processing. The server owns all
//! durable writes and cloud credentials. A missing ACK retries the same batch.
use anyhow::{Result, ensure};
use outpost_audit::{BATCH_SIZE, Batch, Counters, Delta, MAX_FRAME};
use rand_core::{OsRng, RngCore};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    sync::mpsc,
    time,
};

struct Pending {
    rows: Vec<Delta>,
    dropped: u64,
    activity: Vec<(i64, i64)>,
}

impl Pending {
    fn take(counters: &mut Counters) -> Self {
        let (rows, dropped) = counters.take();
        Self {
            rows,
            dropped,
            activity: counters.take_activity(),
        }
    }
}

pub struct Reporter {
    tx: mpsc::Sender<Pending>,
    worker: tokio::task::JoinHandle<()>,
}
impl Reporter {
    pub fn start(path: &Path) -> Self {
        let (tx, rx) = mpsc::channel(2);
        let worker = tokio::spawn(send(path.to_path_buf(), rx));
        Self { tx, worker }
    }

    pub fn flush(&self, counters: &mut Counters) -> bool {
        let Ok(permit) = self.tx.try_reserve() else {
            return false;
        };
        permit.send(Pending::take(counters));
        true
    }

    pub async fn shutdown(self, counters: &mut Counters) {
        let finish = async {
            let _ = self.tx.send(Pending::take(counters)).await;
            drop(self.tx);
            let _ = self.worker.await;
        };
        if time::timeout(Duration::from_secs(3), finish).await.is_err() {
            eprintln!("gateway audit: shutdown timed out with undelivered counters");
        }
    }
}

async fn send(path: PathBuf, mut rx: mpsc::Receiver<Pending>) {
    while let Some(Pending {
        rows,
        mut dropped,
        activity,
    }) = rx.recv().await
    {
        // Preserve the producer's Allow-first ordering, including across retries.
        let mut rows = rows.into_iter();
        let mut activity = activity.into_iter();
        if dropped > 0 {
            eprintln!("gateway audit: capacity reached, {dropped} packet decisions unrecorded");
        }
        loop {
            let batch = Batch {
                id: format!("{:016x}{:016x}", OsRng.next_u64(), OsRng.next_u64()),
                activity: activity.by_ref().take(BATCH_SIZE).collect(),
                rows: rows.by_ref().take(BATCH_SIZE).collect(),
                dropped_packets: std::mem::take(&mut dropped),
            };
            let body = serde_json::to_vec(&batch).expect("serializable audit counters");
            let mut delay = 1;
            while !matches!(
                time::timeout(Duration::from_secs(5), deliver(&path, &body)).await,
                Ok(Ok(()))
            ) {
                eprintln!("gateway audit: waiting for server acknowledgement, retry in {delay}s");
                time::sleep(Duration::from_secs(delay)).await;
                delay = (delay * 2).min(30);
            }
            if rows.len() == 0 && activity.len() == 0 {
                break;
            }
        }
    }
}

async fn deliver(path: &Path, body: &[u8]) -> Result<()> {
    ensure!(body.len() <= MAX_FRAME, "audit batch too large");
    let mut stream = UnixStream::connect(path).await?;
    stream.write_u32(body.len() as u32).await?;
    stream.write_all(body).await?;
    ensure!(stream.read_u8().await? == 1, "no audit acknowledgement");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use outpost_audit::{Action, Bucket, DEFAULT_WINDOW};
    use tokio::net::UnixListener;

    #[tokio::test]
    async fn allow_batches_go_first_and_empty_flush_still_sends_heartbeat() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("audit.sock");
        let listener = UnixListener::bind(&path)?;
        let reporter = Reporter::start(&path);
        let mut counters = Counters::default();
        for i in 1..=BATCH_SIZE {
            for action in [Action::Deny, Action::Allow] {
                counters.record(
                    Bucket::new(
                        1210,
                        DEFAULT_WINDOW,
                        7,
                        std::net::Ipv4Addr::new(192, 0, 2, i as u8).into(),
                        action,
                    ),
                    128,
                );
            }
        }
        reporter.flush(&mut counters);
        reporter.flush(&mut counters);
        for expected in [Some(Action::Allow), Some(Action::Deny), None] {
            let (mut conn, _) = time::timeout(Duration::from_secs(4), listener.accept()).await??;
            let mut bytes = vec![0; conn.read_u32().await? as usize];
            conn.read_exact(&mut bytes).await?;
            let batch: Batch = serde_json::from_slice(&bytes)?;
            if let Some(action) = expected {
                assert_eq!(batch.rows.len(), BATCH_SIZE);
                assert!(batch.rows.iter().all(|row| row.bucket.action == action));
            } else {
                assert!(batch.rows.is_empty());
            }
            conn.write_u8(1).await?;
        }
        drop(reporter.tx);
        reporter.worker.await?;
        Ok(())
    }

    #[tokio::test]
    async fn lost_ack_reuses_batch_id() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db = dir.path().join("control.db");
        let listener = UnixListener::bind(db.with_extension("audit.sock"))?;
        let reporter = Reporter::start(&db.with_extension("audit.sock"));
        let mut counters = Counters::default();
        counters.record(
            Bucket::new(1210, DEFAULT_WINDOW, 7, "192.0.2.1".parse()?, Action::Allow),
            128,
        );
        counters.active(1, 1210);
        reporter.flush(&mut counters);
        let mut ids = Vec::new();
        for n in 0..2 {
            let (mut conn, _) = time::timeout(Duration::from_secs(4), listener.accept()).await??;
            let mut bytes = vec![0; conn.read_u32().await? as usize];
            conn.read_exact(&mut bytes).await?;
            let batch: Batch = serde_json::from_slice(&bytes)?;
            assert_eq!(batch.rows[0].bytes, 128);
            assert_eq!(batch.activity, vec![(1, 1210)]);
            ids.push(batch.id);
            if n == 1 {
                conn.write_u8(1).await?;
            }
        }
        assert_eq!(ids[0], ids[1]);
        drop(reporter.tx);
        reporter.worker.await?;
        Ok(())
    }
}
