//! UTC-aligned aggregation keys. Persistence and transport belong to the consumer.
use outpost_protocol::Action;
use std::{net::IpAddr, num::NonZeroU32};

pub const DEFAULT_WINDOW: NonZeroU32 = NonZeroU32::new(20 * 60).unwrap();

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Bucket {
    pub start: u64,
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
            start: at - at % width,
            user_id,
            destination,
            action,
        }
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
