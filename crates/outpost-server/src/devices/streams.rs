//! One receiver per device. Only a change affecting that receiver wakes it.
use super::{Api, Error, ONLINE_SECONDS};
use axum::http::StatusCode;
use sqlx::SqlitePool;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};

#[derive(Clone, Copy, Debug)]
pub enum Change {
    User(i64),
    Device(i64),
    Settings,
    Shutdown,
}

struct Listener {
    user: i64,
    notify: watch::Sender<Change>,
}

#[derive(Default)]
struct Registry {
    listeners: HashMap<i64, Listener>,
    seen: HashMap<i64, i64>,
    stopped: bool,
    generation: u64,
}

#[derive(Clone)]
pub struct Changes {
    registry: Arc<Mutex<Registry>>,
    slots: Arc<Semaphore>,
}

pub(super) struct ListenerGuard {
    changes: Changes,
    id: i64,
    receiver: watch::Receiver<Change>,
    _slot: OwnedSemaphorePermit,
}

impl Changes {
    pub fn new(limit: usize) -> Self {
        Self {
            registry: Arc::default(),
            slots: Arc::new(Semaphore::new(limit)),
        }
    }

    pub(super) fn reserve(&self) -> Api<OwnedSemaphorePermit> {
        self.slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error(StatusCode::TOO_MANY_REQUESTS, "busy"))
    }

    pub(super) fn subscribe(
        &self,
        slot: OwnedSemaphorePermit,
        id: i64,
        user: i64,
    ) -> Api<ListenerGuard> {
        let mut state = self.registry.lock().unwrap();
        if state.stopped || state.listeners.contains_key(&id) {
            return Err(Error(StatusCode::TOO_MANY_REQUESTS, "busy"));
        }
        let (notify, receiver) = watch::channel(Change::Device(id));
        state.listeners.insert(id, Listener { user, notify });
        Ok(ListenerGuard {
            changes: self.clone(),
            id,
            receiver,
            _slot: slot,
        })
    }

    pub fn send(&self, change: Change) -> usize {
        let mut state = self.registry.lock().unwrap();
        if state.stopped {
            return 0;
        }
        if matches!(change, Change::Settings) {
            // Release at most 1/32 of the fleet per 30ms. Newer versions
            // supersede the remainder. A listener that reconnects reads SQL.
            state.generation += 1;
            let generation = state.generation;
            let batches = state
                .listeners
                .values()
                .map(|l| l.notify.clone())
                .collect::<Vec<_>>();
            let batch_size = batches.len().div_ceil(32).max(1);
            let registry = self.registry.clone();
            tokio::spawn(async move {
                for group in batches.chunks(batch_size) {
                    {
                        let state = registry.lock().unwrap();
                        if state.stopped || state.generation != generation {
                            return;
                        }
                        for sender in group {
                            sender.send_replace(change);
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(30)).await;
                }
            });
            return state.listeners.len();
        }
        let mut notified = 0;
        state.stopped = matches!(change, Change::Shutdown);
        for (&id, listener) in &state.listeners {
            match change {
                Change::User(user) if listener.user != user => continue,
                Change::Device(device) if device != id => continue,
                _ => listener.notify.send_replace(change),
            };
            notified += 1;
        }
        notified
    }

    pub fn seen(&self, id: i64) -> Option<i64> {
        self.registry.lock().unwrap().seen.get(&id).copied()
    }

    // The UI reads the live timestamps from memory. Checkpoint active streams
    // together every five minutes and disconnected devices on the next sweep.
    pub fn start(&self, pool: SqlitePool) {
        let changes = self.clone();
        tokio::spawn(async move {
            let mut tick = 0;
            loop {
                tick = (tick + 1) % 60;
                tokio::time::sleep(Duration::from_secs(5)).await;
                if changes.flush(&pool, tick == 0).await.is_err() {
                    eprintln!("device presence checkpoint failed");
                }
            }
        });
    }

    pub async fn flush(&self, pool: &SqlitePool, all: bool) -> Result<(), sqlx::Error> {
        let rows: Vec<_> = {
            let state = self.registry.lock().unwrap();
            state
                .seen
                .iter()
                .filter(|(id, _)| all || !state.listeners.contains_key(id))
                .map(|(&id, &time)| (id, time))
                .collect()
        };
        if rows.is_empty() {
            return Ok(());
        }
        // A pause clears online_until. A delayed flush must never bring it back.
        sqlx::query(
            "UPDATE devices SET last_seen_at=p.seen,online_until=p.seen+?
            FROM (SELECT json_extract(value,'$[0]') AS device, json_extract(value,'$[1]') AS seen
                  FROM json_each(?)) AS p
            WHERE devices.id=p.device AND revoked_at IS NULL AND online_until IS NOT NULL
              AND coalesce(last_seen_at,0)<p.seen",
        )
        .bind(ONLINE_SECONDS)
        .bind(serde_json::to_string(&rows).unwrap())
        .execute(pool)
        .await?;
        let mut state = self.registry.lock().unwrap();
        for (id, time) in rows {
            if !state.listeners.contains_key(&id) && state.seen.get(&id) == Some(&time) {
                state.seen.remove(&id);
            }
        }
        Ok(())
    }
}

impl ListenerGuard {
    pub(super) fn touch(&self, time: i64) {
        self.changes
            .registry
            .lock()
            .unwrap()
            .seen
            .insert(self.id, time);
    }

    pub(super) async fn next(&mut self) -> Option<()> {
        let change = match tokio::time::timeout(
            Duration::from_secs(super::KEEPALIVE_SECONDS),
            self.receiver.changed(),
        )
        .await
        {
            Err(_) => return Some(()),
            Ok(Err(_)) => return None,
            Ok(Ok(())) => *self.receiver.borrow_and_update(),
        };
        (!matches!(change, Change::Shutdown)).then_some(())
    }
}

impl Drop for ListenerGuard {
    fn drop(&mut self) {
        self.changes
            .registry
            .lock()
            .unwrap()
            .listeners
            .remove(&self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn bounded_leases_checkpoint_together_without_undoing_pause() -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let pool = crate::db::open(&tmp.path().join("presence.db")).await?;
        sqlx::raw_sql(
            "INSERT INTO users(issuer,subject) VALUES ('a','a');
            INSERT INTO devices(user_id,registered_at,public_key,last_seen_at,online_until)
            VALUES(1,0,randomblob(32),10,65),(1,0,randomblob(32),10,NULL);",
        )
        .execute(&pool)
        .await?;
        let changes = Changes::new(2);
        let acquire = |id| changes.subscribe(changes.reserve()?, id, 1);
        let mut a = acquire(1).ok().unwrap();
        let b = acquire(2).ok().unwrap();
        assert!(changes.reserve().is_err());
        a.touch(100);
        b.touch(100);
        changes.flush(&pool, false).await?;
        let seen = || {
            sqlx::query_as::<_, (i64, Option<i64>)>(
                "SELECT last_seen_at,online_until FROM devices ORDER BY id",
            )
            .fetch_all(&pool)
        };
        assert_eq!(seen().await?, vec![(10, Some(65)), (10, None)]);
        changes.flush(&pool, true).await?;
        assert_eq!(
            seen().await?,
            vec![(100, Some(100 + ONLINE_SECONDS)), (10, None)]
        );
        drop(b);
        assert!(changes.reserve().is_ok());
        assert_eq!(changes.send(Change::Shutdown), 1);
        assert!(a.next().await.is_none());
        drop(a);
        changes.flush(&pool, false).await?;
        assert_eq!(changes.seen(1), None);
        Ok(())
    }
}
