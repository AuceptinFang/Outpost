use super::{POLICY_MAX_AGE, TIMER_TICK, now_unix};
use crate::audit::Reporter;
use anyhow::{Result, bail};
use outpost_gateway::{
    policy::PolicySnapshot,
    router::{GatewayEngine, LANES, RoutedPacket, RouterAction, parse_ipv4_addrs},
};
use outpost_protocol::device::{GATEWAY_TUNNEL_IP, tunnel_ipv4};
use std::{
    future::poll_fn,
    io::{self, ErrorKind},
    net::{SocketAddr, UdpSocket as Socket},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    task::Poll,
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    sync::{broadcast, mpsc, watch},
    time,
};
use tun_rs::{InterruptEvent, SyncDevice};

const BURST: usize = 32;
const QUEUE: usize = 256;

#[derive(Clone)]
pub(super) struct Update {
    pub started: time::Instant,
    pub snapshot: Arc<PolicySnapshot>,
    pub lanes: Arc<Lanes>,
}

// Device IDs are bounded by the /16 tunnel pool. Preserve existing sessions,
// then give new peers the least populated lane on the least loaded worker.
// Sparse IDs (e.g. 1 and 65) must not force a collision.
pub(super) struct Lanes(Vec<u8>);

impl Lanes {
    pub fn assign(snapshot: &PolicySnapshot, previous: Option<&Self>, workers: usize) -> Self {
        let mut counts = [0usize; LANES];
        let mut loads = [0usize; LANES];
        let mut lanes = Self(vec![u8::MAX; 1 << 16]);
        let mut added = Vec::new();
        for device in snapshot.devices() {
            let id = device.device_id;
            if let Some(lane) = previous.and_then(|p| p.get(id)) {
                lanes.0[id as usize] = lane as u8;
                counts[lane] += 1;
                loads[lane % workers] += 1;
            } else {
                added.push(id);
            }
        }
        added.sort_unstable();
        for id in added {
            let lane = (0..LANES)
                .min_by_key(|&i| (counts[i], loads[i % workers]))
                .unwrap();
            lanes.0[id as usize] = lane as u8;
            counts[lane] += 1;
            loads[lane % workers] += 1;
        }
        lanes
    }

    pub fn get(&self, id: i64) -> Option<usize> {
        let lane = *self.0.get(id as usize)? as usize;
        (lane < LANES).then_some(lane)
    }
}

impl Update {
    pub fn new(
        started: time::Instant,
        snapshot: PolicySnapshot,
        previous: Option<&Lanes>,
        workers: usize,
    ) -> Self {
        let lanes = Arc::new(Lanes::assign(&snapshot, previous, workers));
        Self {
            started,
            snapshot: Arc::new(snapshot),
            lanes,
        }
    }

    pub fn install(
        self,
        engine: &mut GatewayEngine,
        id: usize,
        count: usize,
    ) -> Option<time::Instant> {
        let deadline = self.started + POLICY_MAX_AGE;
        if deadline <= time::Instant::now() {
            engine.sync_policy(PolicySnapshot::default());
            return None;
        }
        engine.sync_shard(self.snapshot, |device| {
            self.lanes.get(device).filter(|lane| lane % count == id)
        });
        Some(deadline)
    }
}

pub(super) enum Packet {
    Udp(RoutedPacket),
    Tun(Vec<u8>),
}

pub(super) struct Lane {
    udp: Option<UdpSocket>,
    queue: mpsc::Receiver<Packet>,
}

pub(super) fn channel(socket: Option<Socket>) -> io::Result<(mpsc::Sender<Packet>, Lane)> {
    let (tx, queue) = mpsc::channel(QUEUE);
    let udp = socket.map(UdpSocket::from_std).transpose()?;
    Ok((tx, Lane { udp, queue }))
}

pub(super) fn read_tun(
    tun: Arc<SyncDevice>,
    interrupt: Arc<InterruptEvent>,
    queues: Vec<mpsc::Sender<Packet>>,
    drops: Arc<AtomicU64>,
    mut routes: watch::Receiver<Arc<Lanes>>,
) -> Result<()> {
    let mut buf = [0; 2048];
    let mut lanes = routes.borrow().clone();
    loop {
        for i in 0..BURST {
            // Only poll for an interrupt/readiness at the start of a burst.
            let result = if i == 0 {
                tun.recv_intr(&mut buf, &interrupt)
            } else {
                tun.recv(&mut buf)
            };
            let n = match result {
                Ok(0) => bail!("TUN closed"),
                Ok(n) => n,
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => return Ok(()),
                Err(e) => return Err(e.into()),
            };
            let Some((_, dst)) = parse_ipv4_addrs(&buf[..n]) else {
                continue;
            };
            let id = i64::from(dst.to_bits()) - i64::from(GATEWAY_TUNNEL_IP.to_bits());
            if tunnel_ipv4(id) != Some(dst) {
                continue;
            }
            if routes.has_changed().unwrap_or(false) {
                lanes = routes.borrow_and_update().clone();
            }
            let Some(lane) = lanes.get(id) else { continue };
            match queues[lane].try_reserve() {
                Ok(permit) => permit.send(Packet::Tun(buf[..n].to_vec())),
                Err(mpsc::error::TrySendError::Full(_)) => {
                    drops.fetch_add(1, Ordering::Relaxed);
                }
                Err(_) => return Ok(()),
            }
        }
    }
}

enum Ready {
    Socket(usize),
    Queue(usize, Packet),
}

// Walk the two inputs of every assigned lane in circular order. Even on one
// core a hot socket gets at most BURST packets before other inputs get a turn.
async fn next(lanes: &mut [Lane], cursor: &mut usize) -> io::Result<Ready> {
    poll_fn(|cx| {
        for _ in 0..2 * lanes.len() {
            let index = *cursor / 2;
            let socket = cursor.is_multiple_of(2);
            *cursor = (*cursor + 1) % (2 * lanes.len());
            let lane = &mut lanes[index];
            if socket {
                if let Some(udp) = &lane.udp
                    && let Poll::Ready(result) = udp.poll_recv_ready(cx)
                {
                    return Poll::Ready(result.map(|_| Ready::Socket(index)));
                }
            } else if let Poll::Ready(packet) = lane.queue.poll_recv(cx) {
                return Poll::Ready(
                    packet
                        .map(|p| Ready::Queue(index, p))
                        .ok_or(ErrorKind::BrokenPipe.into()),
                );
            }
        }
        Poll::Pending
    })
    .await
}

#[derive(Default)]
pub(super) struct Failures {
    udp: u64,
    tun: u64,
    retries: u64,
}

impl Failures {
    // One bounded retry handles transient backpressure. Never wait on a
    // descriptor while another peer or a revocation may be ready.
    fn write(&mut self, len: usize, mut send: impl FnMut() -> io::Result<usize>) -> bool {
        let mut result = send();
        if matches!(&result, Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted))
        {
            self.retries += 1;
            result = send();
        }
        matches!(result, Ok(n) if n == len)
    }

    pub fn udp(&mut self, udp: &Socket, dst: SocketAddr, pkt: &[u8]) {
        if !self.write(pkt.len(), || udp.send_to(pkt, dst)) {
            self.udp += 1;
        }
    }

    pub fn report(&mut self, worker: impl std::fmt::Display) {
        if self.udp + self.tun + self.retries > 0 {
            eprintln!(
                "gateway send drops: worker={worker}, udp={}, tun={}, retries={}",
                self.udp, self.tun, self.retries
            );
            *self = Self::default();
        }
    }
}

pub(super) struct Worker {
    pub id: usize,
    pub count: usize,
    pub engine: GatewayEngine,
    pub lanes: Vec<Lane>,
    pub udp: Socket,
    pub tun: Arc<SyncDevice>,
    pub audit: Reporter,
    pub failures: Failures,
}

impl Worker {
    fn send(&mut self, actions: Vec<RouterAction>) {
        for action in actions {
            match action {
                RouterAction::SendUdp(dst, pkt) => self.failures.udp(&self.udp, dst, &pkt),
                RouterAction::SendTun(pkt) => {
                    if !self.failures.write(pkt.len(), || self.tun.send(&pkt)) {
                        self.failures.tun += 1;
                    }
                }
            }
        }
    }

    fn burst(&mut self, ready: Ready) {
        match ready {
            Ready::Socket(index) => {
                let mut buf = [0; 2048];
                for _ in 0..BURST {
                    let udp = self.lanes[index].udp.as_ref().unwrap();
                    let Ok((n, src)) = udp.try_recv_from(&mut buf) else {
                        break;
                    };
                    // Do not admit handshakes here, even during socket setup.
                    if buf[..n].starts_with(&[4, 0, 0, 0]) {
                        let actions = self.engine.handle_udp(src, &buf[..n], now_unix());
                        self.send(actions);
                    }
                }
            }
            Ready::Queue(index, first) => {
                let mut packet = first;
                for i in 1..=BURST {
                    match packet {
                        Packet::Udp(p) => {
                            let actions = self.engine.handle_routed(p, now_unix());
                            self.send(actions);
                        }
                        Packet::Tun(p) => {
                            if let Some((dst, enc)) = self.engine.handle_tun(&p, now_unix()) {
                                self.failures.udp(&self.udp, dst, &enc);
                            }
                        }
                    }
                    if i == BURST {
                        break;
                    }
                    let Ok(next) = self.lanes[index].queue.try_recv() else {
                        break;
                    };
                    packet = next;
                }
            }
        }
    }

    pub async fn run(mut self, mut updates: broadcast::Receiver<Update>) -> Result<()> {
        let mut cursor = 0;
        let mut wg = time::interval(TIMER_TICK);
        let mut flush = time::interval_at(
            time::Instant::now() + Duration::from_secs(5),
            Duration::from_secs(5),
        );
        wg.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
        flush.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
        let expiry = time::sleep(POLICY_MAX_AGE);
        tokio::pin!(expiry);
        let mut active = false;
        let mut flushed = self.engine.stats();
        let result = loop {
            tokio::select! {
                biased;
                _ = &mut expiry, if active => {
                    self.engine.sync_policy(PolicySnapshot::default());
                    active = false;
                    eprintln!("policy expired on worker {}, peers removed", self.id);
                }
                update = updates.recv() => match update {
                    Ok(update) => {
                        let deadline = update.install(&mut self.engine, self.id, self.count);
                        active = deadline.is_some();
                        if let Some(end) = deadline {
                            expiry.as_mut().reset(end);
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => break Ok(()),
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        // Missed snapshots may contain a revocation or read failure.
                        self.engine.sync_policy(PolicySnapshot::default());
                        active = false;
                    }
                },
                _ = flush.tick() => {
                    // One idle heartbeat for the entire gateway. Backed-up workers
                    // keep their counters and retry even if traffic stops.
                    let stats = self.engine.stats();
                    if (self.id == 0 || stats != flushed) && self.audit.flush(&mut self.engine.audit) {
                        flushed = stats;
                    }
                    self.failures.report(self.id);
                }
                _ = wg.tick() => {
                    for (dst, pkt) in self.engine.tick_timers() {
                        self.failures.udp(&self.udp, dst, &pkt);
                    }
                }
                ready = next(&mut self.lanes, &mut cursor) => match ready {
                    Ok(ready) => self.burst(ready),
                    Err(e) => break Err(e.into()),
                }
            }
        };
        self.failures.report(self.id);
        self.audit.shutdown(&mut self.engine.audit).await;
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use boringtun::{
        noise::{Packet as WgPacket, Tunn, TunnResult},
        x25519::{PublicKey, StaticSecret},
    };
    use outpost_audit::policy::{DeviceRow, GatewayPolicy};
    use rand_core::OsRng;

    fn snapshot(peers: &[(i64, &StaticSecret)]) -> PolicySnapshot {
        PolicySnapshot::from_policy(GatewayPolicy {
            device_rows: peers
                .iter()
                .map(|&(id, secret)| DeviceRow {
                    id,
                    user_id: 1,
                    public_key: PublicKey::from(secret).as_bytes().to_vec(),
                })
                .collect(),
            target_rows: vec![],
            audit_window: None,
        })
    }

    #[test]
    fn same_address_peers_get_distinct_sessions_and_keep_ownership_across_refresh() {
        let key = StaticSecret::random_from_rng(OsRng);
        let ingress = GatewayEngine::new(key.clone());
        let mut workers = [GatewayEngine::new(key.clone()), GatewayEngine::new(key)];
        let a = StaticSecret::random_from_rng(OsRng);
        let b = StaticSecret::random_from_rng(OsRng);
        let peers = [(1, &a), (65, &b)];
        let update = Update::new(time::Instant::now(), snapshot(&peers), None, 2);
        let routes = super::super::device_routes(&update);
        let src = "192.0.2.1:51820".parse().unwrap();
        for (id, engine) in workers.iter_mut().enumerate() {
            update.clone().install(engine, id, 2).unwrap();
            assert_eq!(engine.peer_count(), 1);
            let secret = peers[id].1;
            let mut client = Tunn::new(secret.clone(), ingress.public_key(), None, None, 1, None);
            let mut buf = [0; 2048];
            let TunnResult::WriteToNetwork(init) =
                client.format_handshake_initiation(&mut buf, true)
            else {
                panic!()
            };
            let packet = ingress.dispatch(src, init).unwrap();
            let outpost_gateway::router::Route::Initiator(public) = packet.route() else {
                panic!()
            };
            assert_eq!(routes[&public], id);
            let actions = engine.handle_routed(packet, 0);
            let [RouterAction::SendUdp(_, reply)] = &actions[..] else {
                panic!()
            };
            let TunnResult::WriteToNetwork(keepalive) = client.decapsulate(None, reply, &mut buf)
            else {
                panic!()
            };
            let WgPacket::PacketData(data) = Tunn::parse_incoming_packet(keepalive).unwrap() else {
                panic!()
            };
            assert_eq!((data.receiver_idx >> 8) as usize % LANES, id);
            assert!(engine.handle_udp(src, keepalive, 0).is_empty());
            assert_eq!(engine.stats().dropped_unknown_peer, 0);
        }
        let changed = Update::new(
            time::Instant::now(),
            snapshot(&peers[1..]),
            Some(&update.lanes),
            2,
        );
        assert_eq!(changed.lanes.get(65), Some(1));
        for (id, engine) in workers.iter_mut().enumerate() {
            changed.clone().install(engine, id, 2).unwrap();
            assert_eq!(engine.peer_count(), id);
            let mut stale = update.clone();
            stale.started -= POLICY_MAX_AGE;
            assert!(stale.install(engine, id, 2).is_none());
            assert_eq!(engine.peer_count(), 0);
        }
    }

    #[tokio::test]
    async fn hot_socket_and_full_return_queue_cannot_starve_a_second_lane() -> Result<()> {
        let socket = Socket::bind("127.0.0.1:0")?;
        socket.set_nonblocking(true)?;
        let addr = socket.local_addr()?;
        let sender = Socket::bind("127.0.0.1:0")?;
        let (hot, first) = channel(Some(socket))?;
        let (quiet, second) = channel(None)?;
        let mut lanes = [first, second];
        let mut cursor = 0;
        sender.send_to(&[1], addr)?;
        lanes[0].udp.as_ref().unwrap().readable().await?;
        for _ in 0..QUEUE {
            hot.try_send(Packet::Tun(vec![1])).unwrap();
        }
        assert!(hot.try_reserve().is_err());
        quiet.try_send(Packet::Tun(vec![2])).unwrap();
        assert!(matches!(
            next(&mut lanes, &mut cursor).await?,
            Ready::Socket(0)
        ));
        assert!(matches!(
            next(&mut lanes, &mut cursor).await?,
            Ready::Queue(0, _)
        ));
        assert!(matches!(
            next(&mut lanes, &mut cursor).await?,
            Ready::Queue(1, _)
        ));
        assert!(matches!(
            next(&mut lanes, &mut cursor).await?,
            Ready::Socket(0)
        ));
        Ok(())
    }

    #[test]
    fn transient_send_pressure_gets_one_retry() {
        let mut failures = Failures::default();
        let mut calls = 0;
        assert!(failures.write(10, || {
            calls += 1;
            if calls == 1 {
                Err(ErrorKind::WouldBlock.into())
            } else {
                Ok(10)
            }
        }));
        assert!(!failures.write(10, || Err(ErrorKind::WouldBlock.into())));
        assert!(!failures.write(10, || Err(ErrorKind::PermissionDenied.into())));
        assert_eq!(failures.retries, 2);
    }
}
