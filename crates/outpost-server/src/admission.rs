//! Admission budget for unauthenticated device pairing requests.
use axum::http::{HeaderMap, StatusCode};
use std::{
    collections::HashMap,
    net::IpAddr,
    time::{Duration, Instant},
};

pub(crate) fn trust_real_ip() -> bool {
    std::env::var("OUTPOST_TRUST_REAL_IP").as_deref() == Ok("1")
}

pub(crate) struct Admission {
    global: Instant,
    sources: Option<HashMap<IpAddr, Instant>>,
}

// Each accepted request reserves one interval. Idle sources recover their burst.
fn reserve(next: Instant, now: Instant, interval: Duration, burst: u32) -> Option<Instant> {
    let end = next.max(now) + interval;
    (end <= now + interval * burst).then_some(end)
}

impl Admission {
    pub(crate) fn new(by_ip: bool) -> Self {
        Self {
            global: Instant::now(),
            sources: by_ip.then(HashMap::new),
        }
    }

    pub(crate) fn admit(&mut self, headers: &HeaderMap, now: Instant) -> Result<(), StatusCode> {
        let interval = Duration::from_millis(80);
        let global =
            reserve(self.global, now, interval, 128).ok_or(StatusCode::TOO_MANY_REQUESTS)?;
        if let Some(sources) = &mut self.sources {
            let ip = headers
                .get("x-real-ip")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<IpAddr>().ok())
                .ok_or(StatusCode::BAD_REQUEST)?
                .to_canonical();
            if sources.len() >= 1024 {
                sources.retain(|_, next| *next > now);
            }
            let next = sources.entry(ip).or_insert(now);
            *next = reserve(*next, now, Duration::from_secs(2), 16)
                .ok_or(StatusCode::TOO_MANY_REQUESTS)?;
        }
        self.global = global;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn proxy_quota_is_isolated_and_refills() {
        let mut gate = Admission::new(true);
        let now = Instant::now();
        let mut headers = HeaderMap::new();
        assert!(gate.admit(&headers, now).is_err());
        headers.insert("x-real-ip", "192.0.2.1".parse().unwrap());
        for _ in 0..16 {
            assert!(gate.admit(&headers, now).is_ok());
        }
        headers.insert("x-real-ip", "::ffff:192.0.2.1".parse().unwrap());
        assert_eq!(
            gate.admit(&headers, now),
            Err(StatusCode::TOO_MANY_REQUESTS)
        );
        assert!(gate.admit(&headers, now + Duration::from_secs(2)).is_ok());
        headers.insert("x-real-ip", "192.0.2.2".parse().unwrap());
        assert!(gate.admit(&headers, now + Duration::from_secs(2)).is_ok());
    }

    #[test]
    fn shared_budget_recovers_without_waiting_for_pairings_to_expire() {
        let mut gate = Admission::new(false);
        let now = Instant::now();
        let headers = HeaderMap::new();
        for _ in 0..128 {
            assert!(gate.admit(&headers, now).is_ok());
        }
        assert!(gate.admit(&headers, now).is_err());
        assert!(
            gate.admit(&headers, now + Duration::from_millis(80))
                .is_ok()
        );
    }
}
