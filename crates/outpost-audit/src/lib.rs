//! UTC-aligned aggregation keys. Persistence and transport belong to the consumer.
pub use outpost_protocol::Action;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    num::NonZeroU32,
};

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
    /// Local-only (device ID, last allowed packet time) pairs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub activity: Vec<(i64, i64)>,
}

pub const BATCH_SIZE: usize = 128;
pub const MAX_FRAME: usize = 64 * 1024;
pub const MAX_ALLOW_KEYS: usize = 8192;
pub const MAX_DENY_KEYS: usize = 4096;
pub const MAX_ALLOW_PER_USER: usize = 1024;
pub const MAX_DENY_PER_USER: usize = 256;
pub const MAX_OVERFLOW_KEYS: usize = 1024;

fn overflow_bucket(bucket: Bucket) -> Bucket {
    let destination = match bucket.destination {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    Bucket {
        destination,
        ..bucket
    }
}

/// Only authenticated, attributable decisions enter the counters. Never store packets.
/// Separate Allow/Deny and per-user key budgets prevent one user flooding random
/// destinations from blinding audit visibility for other users or their own allowed flows.
#[derive(Default)]
pub struct Counters {
    activity: HashMap<i64, i64>,
    pending: HashMap<Bucket, Delta>,
    overflow: HashMap<Bucket, Delta>,
    allow_keys: usize,
    deny_keys: usize,
    user_allow: HashMap<i64, usize>,
    user_deny: HashMap<i64, usize>,
    dropped: u64,
}

impl Counters {
    pub fn active(&mut self, device: i64, at: i64) {
        self.activity.insert(device, at);
    }

    pub fn take_activity(&mut self) -> Vec<(i64, i64)> {
        self.activity.drain().collect()
    }

    pub fn record(&mut self, bucket: Bucket, bytes: usize) {
        if bucket.destination.is_unspecified() {
            self.record_overflow(bucket, bytes);
            return;
        }
        if let Some(entry) = self.pending.get_mut(&bucket) {
            entry.packets += 1;
            entry.bytes += bytes as u64;
            return;
        }
        let within_budget = match bucket.action {
            Action::Allow => {
                self.allow_keys < MAX_ALLOW_KEYS
                    && self.user_allow.get(&bucket.user_id).copied().unwrap_or(0)
                        < MAX_ALLOW_PER_USER
            }
            Action::Deny => {
                self.deny_keys < MAX_DENY_KEYS
                    && self.user_deny.get(&bucket.user_id).copied().unwrap_or(0) < MAX_DENY_PER_USER
            }
        };
        if !within_budget {
            self.record_overflow(overflow_bucket(bucket), bytes);
            return;
        }
        match bucket.action {
            Action::Allow => {
                self.allow_keys += 1;
                *self.user_allow.entry(bucket.user_id).or_default() += 1;
            }
            Action::Deny => {
                self.deny_keys += 1;
                *self.user_deny.entry(bucket.user_id).or_default() += 1;
            }
        }
        self.pending.insert(
            bucket,
            Delta {
                bucket,
                packets: 1,
                bytes: bytes as u64,
            },
        );
    }

    fn record_overflow(&mut self, bucket: Bucket, bytes: usize) {
        if let Some(entry) = self.overflow.get_mut(&bucket) {
            entry.packets += 1;
            entry.bytes += bytes as u64;
            return;
        }
        if self.overflow.len() >= MAX_OVERFLOW_KEYS {
            self.dropped += 1;
            return;
        }
        self.overflow.insert(
            bucket,
            Delta {
                bucket,
                packets: 1,
                bytes: bytes as u64,
            },
        );
    }

    pub fn take(&mut self) -> (Vec<Delta>, u64) {
        self.allow_keys = 0;
        self.deny_keys = 0;
        self.user_allow.clear();
        self.user_deny.clear();
        let mut rows = Vec::with_capacity(self.pending.len() + self.overflow.len());
        let mut denies = Vec::new();
        for (_, delta) in self.pending.drain().chain(self.overflow.drain()) {
            if delta.bucket.action == Action::Allow {
                rows.push(delta);
            } else {
                denies.push(delta);
            }
        }
        rows.extend(denies);
        (rows, std::mem::take(&mut self.dropped))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn separates_boundaries_and_decisions() {
        let key =
            |at, action| Bucket::new(at, DEFAULT_WINDOW, 7, Ipv4Addr::LOCALHOST.into(), action);
        assert_eq!(key(0, Action::Allow), key(1199, Action::Allow));
        assert_ne!(key(1199, Action::Allow), key(1200, Action::Allow));
        assert_ne!(key(0, Action::Allow), key(0, Action::Deny));
    }

    #[test]
    fn allow_overflow_preserves_totals_and_resets_after_flush() {
        let mut counters = Counters::default();
        let key = |n| {
            Bucket::new(
                1200,
                DEFAULT_WINDOW,
                1,
                Ipv4Addr::from(n).into(),
                Action::Allow,
            )
        };
        let limit = MAX_ALLOW_PER_USER as u32;
        for i in 1..=limit + 2 {
            counters.record(key(i), 100);
        }
        let (rows, dropped) = counters.take();
        assert_eq!(dropped, 0);
        assert_eq!(rows.len(), MAX_ALLOW_PER_USER + 1);
        let summary = rows.iter().find(|row| row.bucket == key(0)).unwrap();
        assert_eq!((summary.packets, summary.bytes), (2, 200));
        assert_eq!(
            rows.iter().map(|r| r.bytes).sum::<u64>(),
            u64::from(limit + 2) * 100
        );

        let previously_summarized = key(limit + 1);
        counters.record(previously_summarized, 40);
        let (rows, dropped) = counters.take();
        assert_eq!(dropped, 0);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].bucket, previously_summarized);
        assert_eq!((rows[0].packets, rows[0].bytes), (1, 40));
    }

    #[test]
    fn deny_flood_by_one_user_cannot_blind_allow_or_other_users() {
        let mut counters = Counters::default();
        // User 1 floods far more distinct denied destinations than the global allow/deny caps.
        for i in 1..=10_000u32 {
            let ip = Ipv4Addr::from(0x0100_0000 + i);
            counters.record(
                Bucket::new(1200, DEFAULT_WINDOW, 1, ip.into(), Action::Deny),
                60,
            );
        }
        // User 1's own allowed flow and User 2's allowed + denied flows must still be recorded.
        let u1_allow = Bucket::new(
            1200,
            DEFAULT_WINDOW,
            1,
            Ipv4Addr::new(198, 51, 100, 1).into(),
            Action::Allow,
        );
        let u2_allow = Bucket::new(
            1200,
            DEFAULT_WINDOW,
            2,
            Ipv4Addr::new(198, 51, 100, 2).into(),
            Action::Allow,
        );
        let u2_deny = Bucket::new(
            1200,
            DEFAULT_WINDOW,
            2,
            Ipv4Addr::new(203, 0, 113, 2).into(),
            Action::Deny,
        );
        counters.record(u1_allow, 200);
        counters.record(u2_allow, 300);
        counters.record(u2_deny, 80);

        let (rows, dropped) = counters.take();
        assert_eq!(dropped, 0);
        assert!(rows.iter().any(|d| d.bucket == u1_allow && d.bytes == 200));
        assert!(rows.iter().any(|d| d.bucket == u2_allow && d.bytes == 300));
        assert!(rows.iter().any(|d| d.bucket == u2_deny && d.bytes == 80));

        // User 1's excess denied destinations rolled up cleanly into their 0.0.0.0 overflow bucket.
        let u1_overflow = rows
            .iter()
            .find(|d| {
                d.bucket.user_id == 1
                    && d.bucket.action == Action::Deny
                    && d.bucket.destination == IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            })
            .expect("expected overflow summary bucket for user 1");
        assert_eq!(u1_overflow.packets, (10_000 - MAX_DENY_PER_USER) as u64);
        assert_eq!(
            rows.iter()
                .filter(|d| d.bucket.user_id == 1 && d.bucket.action == Action::Deny)
                .count(),
            MAX_DENY_PER_USER + 1
        );
    }
}
