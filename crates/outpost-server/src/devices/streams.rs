//! Short-lived overlaps are normal when a device changes networks.
use super::{Api, Error, KEEPALIVE_SECONDS};
use axum::http::StatusCode;
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    sync::{broadcast, watch},
    time::{Instant, timeout_at},
};

#[derive(Clone, Copy, Debug)]
pub enum Change {
    User(i64),
    Device(i64),
    Settings,
    Shutdown,
}

struct Listener {
    device: i64,
    user: i64,
    notify: watch::Sender<()>,
    until: Instant,
}

#[derive(Clone)]
pub struct Changes {
    // Dropping all senders on shutdown wakes every receiver.
    listeners: Arc<Mutex<Option<Vec<Listener>>>>,
    gateway: broadcast::Sender<Change>,
    limit: usize,
}

pub(super) struct Events {
    receiver: watch::Receiver<()>,
    until: Instant,
}

impl Events {
    pub(super) async fn next(&mut self) -> Option<()> {
        let heartbeat = Instant::now() + Duration::from_secs(KEEPALIVE_SECONDS);
        if matches!(
            timeout_at(heartbeat.min(self.until), self.receiver.changed()).await,
            Ok(Err(_))
        ) {
            return None;
        }
        (Instant::now() < self.until && self.receiver.has_changed().is_ok()).then_some(())
    }
}

impl Changes {
    pub fn new(limit: usize) -> Self {
        let (gateway, _) = broadcast::channel(64);
        Self {
            listeners: Arc::new(Mutex::new(Some(Vec::new()))),
            gateway,
            limit,
        }
    }

    pub fn subscribe_gateway(&self) -> broadcast::Receiver<Change> {
        self.gateway.subscribe()
    }

    pub fn notify_gateway(&self, change: Change) {
        let _ = self.gateway.send(change);
    }

    pub(super) fn subscribe(&self, device: i64, user: i64) -> Api<Events> {
        let mut guard = self.listeners.lock().unwrap();
        let listeners = guard
            .as_mut()
            .ok_or(Error(StatusCode::SERVICE_UNAVAILABLE, "stopping"))?;
        let now = Instant::now();
        listeners.retain(|l| !l.notify.is_closed() && l.until > now);
        // Retire the oldest overlap first. Even a full registry permits a reconnect.
        let mut same = listeners
            .iter()
            .enumerate()
            .filter(|(_, l)| l.device == device);
        if let Some((oldest, _)) = same.next()
            && (same.count() >= 2 || listeners.len() >= self.limit)
        {
            listeners.remove(oldest);
        }
        if listeners.len() >= self.limit {
            return Err(Error(StatusCode::TOO_MANY_REQUESTS, "busy"));
        }
        // Spread routine reconnects over the last minute.
        let until = now + Duration::from_secs(600 - device.unsigned_abs() % 61);
        let (notify, receiver) = watch::channel(());
        listeners.push(Listener {
            device,
            user,
            notify,
            until,
        });
        Ok(Events { receiver, until })
    }

    pub(super) fn pause(&self, device: i64) {
        if let Some(listeners) = self.listeners.lock().unwrap().as_mut() {
            listeners.retain(|l| l.device != device);
        }
    }

    pub fn send(&self, change: Change) -> usize {
        let _ = self.gateway.send(change);
        let mut guard = self.listeners.lock().unwrap();
        if matches!(change, Change::Shutdown) {
            return guard.take().map_or(0, |listeners| listeners.len());
        }
        let Some(listeners) = guard.as_mut() else {
            return 0;
        };
        let now = Instant::now();
        listeners.retain(|l| !l.notify.is_closed() && l.until > now);
        let mut notified = 0;
        for listener in listeners {
            match change {
                Change::User(id) if listener.user != id => continue,
                Change::Device(id) if listener.device != id => continue,
                _ => listener.notify.send_replace(()),
            }
            notified += 1;
        }
        notified
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn overlaps_are_bounded_and_pause_closes_only_this_device() {
        let changes = Changes::new(4);
        let watch = |id| changes.subscribe(id, 1).ok().unwrap();
        let mut other = watch(2);
        let mut old = watch(1);
        let mut a = watch(1);
        let mut b = watch(1);
        assert!(changes.subscribe(3, 1).is_err());
        let mut c = watch(1);
        assert!(old.next().await.is_none());
        assert_eq!(changes.send(Change::Settings), 4);
        assert!(a.next().await.is_some());
        assert!(other.next().await.is_some());
        changes.pause(1);
        assert!(a.next().await.is_none());
        assert!(b.next().await.is_none());
        assert!(c.next().await.is_none());
        assert_eq!(changes.send(Change::Shutdown), 1);
        assert!(other.next().await.is_none());
        assert!(changes.subscribe(1, 1).is_err());
    }

    #[tokio::test]
    async fn hard_deadline_ends_even_a_busy_stream() {
        let changes = Changes::new(1);
        let mut stream = changes.subscribe(1, 1).ok().unwrap();
        changes.send(Change::Device(1));
        stream.until = Instant::now();
        assert!(stream.next().await.is_none());
        drop(stream);
        assert!(changes.subscribe(2, 1).is_ok());
    }
}
