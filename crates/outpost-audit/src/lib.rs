//! UTC-aligned aggregation keys. Persistence and transport belong to the consumer.
pub use outpost_protocol::Action;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::{net::IpAddr, num::NonZeroU32};

pub const DEFAULT_WINDOW: NonZeroU32 = NonZeroU32::new(20 * 60).unwrap();

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
pub struct Bucket {
    pub start: u64,
    pub seconds: NonZeroU32,
    pub user_id: i64,
    pub destination: IpAddr,
    pub action: Action,
}

impl Bucket {
    pub fn new(
        at: u64,
        window: NonZeroU32,
        user_id: i64,
        destination: IpAddr,
        action: Action,
    ) -> Self {
        let width = u64::from(window.get());
        Self {
            seconds: window,
            start: at - at % width,
            user_id,
            destination,
            action,
        }
    }
}

pub mod policy;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Delta {
    pub bucket: Bucket,
    pub packets: u64,
    pub bytes: u64,
}

#[derive(Serialize, Deserialize)]
pub struct Batch {
    pub id: String,
    pub rows: Vec<Delta>,
    pub dropped_packets: u64,
}

pub const BATCH_SIZE: usize = 128;
pub const MAX_FRAME: usize = 64 * 1024;
const MAX_KEYS: usize = 8192;

/// Only authenticated, attributable decisions enter the counters. Never store packets.
#[derive(Default)]
pub struct Counters {
    pending: HashMap<Bucket, Delta>,
    dropped: u64,
}

impl Counters {
    pub fn record(&mut self, bucket: Bucket, bytes: usize) {
        if self.pending.len() >= MAX_KEYS && !self.pending.contains_key(&bucket) {
            self.dropped += 1;
            return;
        }
        let entry = self.pending.entry(bucket).or_insert(Delta {
            bucket,
            packets: 0,
            bytes: 0,
        });
        entry.packets += 1;
        entry.bytes += bytes as u64;
    }

    pub fn take(&mut self) -> (Vec<Delta>, u64) {
        (
            self.pending.drain().map(|(_, v)| v).collect(),
            std::mem::take(&mut self.dropped),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn separates_boundaries_and_decisions() {
        let key =
            |at, action| Bucket::new(at, DEFAULT_WINDOW, 7, Ipv4Addr::LOCALHOST.into(), action);
        assert_eq!(key(0, Action::Allow), key(1199, Action::Allow));
        assert_ne!(key(1199, Action::Allow), key(1200, Action::Allow));
        assert_ne!(key(0, Action::Allow), key(0, Action::Deny));
    }
}
