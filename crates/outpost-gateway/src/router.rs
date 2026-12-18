//! Pure-Rust multi-peer WireGuard router with per-packet policy enforcement.
//! Operates on raw UDP datagrams and IPv4 packets so it can run over a real
//! TUN interface in production and in-memory channels in tests.
use crate::{
    Decision,
    policy::{ActiveDevice, PolicySnapshot},
};
use boringtun::{
    noise::{Packet, Tunn, TunnResult, handshake::parse_handshake_anon, rate_limiter::RateLimiter},
    x25519::{PublicKey, StaticSecret},
};
use outpost_audit::{Action, Bucket, Counters, DEFAULT_WINDOW};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
};

const HANDSHAKE_RATE_LIMIT: u64 = 100;
const MAX_PACKET: usize = 2048;

#[derive(Debug, PartialEq, Eq)]
pub enum RouterAction {
    SendUdp(SocketAddr, Vec<u8>),
    SendTun(Vec<u8>),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GatewayStats {
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub dropped_policy: u64,
    pub dropped_spoof: u64,
    pub dropped_unknown_peer: u64,
}

struct Peer {
    device: ActiveDevice,
    endpoint: Option<SocketAddr>,
    tunn: Tunn,
}

pub struct GatewayEngine {
    secret: StaticSecret,
    public: PublicKey,
    rate_limiter: RateLimiter,
    tunnel_mac_verifier: Arc<RateLimiter>,
    peers: HashMap<u32, Peer>,
    by_pubkey: HashMap<[u8; 32], u32>,
    by_tunnel_ip: HashMap<Ipv4Addr, u32>,
    next_index: u32,
    policy: PolicySnapshot,
    stats: GatewayStats,
    pub audit: Counters,
}

impl GatewayEngine {
    pub fn new(secret: StaticSecret) -> Self {
        let public = PublicKey::from(&secret);
        let rate_limiter = RateLimiter::new(&public, HANDSHAKE_RATE_LIMIT);
        // BoringTun's public decapsulate() always verifies MACs again. Only the
        // ingress limiter should count handshakes and issue cookie challenges.
        let tunnel_mac_verifier = Arc::new(RateLimiter::new(&public, u64::MAX));
        Self {
            secret,
            public,
            rate_limiter,
            tunnel_mac_verifier,
            peers: HashMap::new(),
            by_pubkey: HashMap::new(),
            by_tunnel_ip: HashMap::new(),
            next_index: 1,
            policy: PolicySnapshot::default(),
            stats: GatewayStats::default(),
            audit: Counters::default(),
        }
    }

    pub fn public_key(&self) -> PublicKey {
        self.public
    }

    pub fn stats(&self) -> GatewayStats {
        self.stats
    }

    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    /// Reconcile live WireGuard peers and policy rules against a fresh snapshot.
    /// Revoked or changed devices are immediately evicted.
    pub fn sync_policy(&mut self, snapshot: PolicySnapshot) {
        let stale: Vec<u32> = self
            .peers
            .iter()
            .filter_map(|(&idx, peer)| {
                let current = snapshot.get_device(peer.device.device_id);
                (current != Some(&peer.device)).then_some(idx)
            })
            .collect();
        for idx in stale {
            if let Some(peer) = self.peers.remove(&idx) {
                self.by_pubkey.remove(&peer.device.public_key);
                self.by_tunnel_ip.remove(&peer.device.tunnel_ip);
            }
        }

        for device in snapshot.devices() {
            if self.by_pubkey.contains_key(&device.public_key) {
                continue;
            }
            let peer_pub = PublicKey::from(device.public_key);
            if !self.secret.diffie_hellman(&peer_pub).was_contributory() {
                continue;
            }
            let idx = self.alloc_index();
            let tunn = Tunn::new(
                self.secret.clone(),
                peer_pub,
                None,
                None,
                idx,
                Some(self.tunnel_mac_verifier.clone()),
            );
            self.by_pubkey.insert(device.public_key, idx);
            self.by_tunnel_ip.insert(device.tunnel_ip, idx);
            self.peers.insert(
                idx,
                Peer {
                    device: device.clone(),
                    endpoint: None,
                    tunn,
                },
            );
        }

        self.policy = snapshot;
    }

    fn alloc_index(&mut self) -> u32 {
        loop {
            let idx = self.next_index;
            self.next_index = (self.next_index + 1) & 0x00ff_ffff;
            if self.next_index == 0 {
                self.next_index = 1;
            }
            if !self.peers.contains_key(&idx) {
                return idx;
            }
        }
    }

    /// Process one incoming WireGuard UDP datagram from `src`.
    pub fn handle_udp(&mut self, src: SocketAddr, datagram: &[u8], now: i64) -> Vec<RouterAction> {
        let mut actions = Vec::new();
        // Check MACs and load before anonymous DH or any peer access.
        let mut out = [0u8; MAX_PACKET];
        let parsed = match self
            .rate_limiter
            .verify_packet(Some(src.ip()), datagram, &mut out)
        {
            Ok(packet) => packet,
            Err(TunnResult::WriteToNetwork(cookie)) => {
                return vec![RouterAction::SendUdp(src, cookie.to_vec())];
            }
            Err(_) => return actions,
        };
        let peer_idx = match &parsed {
            Packet::HandshakeInit(init) => {
                let Ok(half) = parse_handshake_anon(&self.secret, &self.public, init) else {
                    return actions;
                };
                match self.by_pubkey.get(&half.peer_static_public) {
                    Some(&idx) => idx,
                    None => {
                        self.stats.dropped_unknown_peer += 1;
                        return actions;
                    }
                }
            }
            Packet::HandshakeResponse(p) => p.receiver_idx >> 8,
            Packet::PacketCookieReply(p) => p.receiver_idx >> 8,
            Packet::PacketData(p) => p.receiver_idx >> 8,
        };

        let Some(peer) = self.peers.get_mut(&peer_idx) else {
            self.stats.dropped_unknown_peer += 1;
            return actions;
        };

        let mut input = datagram;
        loop {
            match peer.tunn.decapsulate(Some(src.ip()), input, &mut out) {
                TunnResult::Done => {
                    // Only an authenticated keepalive proves the sender's identity.
                    // Cookie replies and an empty queue also return Done.
                    if !input.is_empty() && matches!(parsed, Packet::PacketData(_)) {
                        peer.endpoint = Some(src);
                    }
                    break;
                }
                TunnResult::Err(_) => break,
                TunnResult::WriteToNetwork(reply) => {
                    if !input.is_empty() {
                        // A completed handshake emits a response or a keepalive.
                        // Never roam or drain queued traffic on a cookie challenge.
                        if !matches!(
                            (&parsed, Tunn::parse_incoming_packet(reply)),
                            (Packet::HandshakeInit(_), Ok(Packet::HandshakeResponse(_)))
                                | (Packet::HandshakeResponse(_), Ok(Packet::PacketData(_)))
                        ) {
                            break;
                        }
                        peer.endpoint = Some(src);
                    }
                    actions.push(RouterAction::SendUdp(src, reply.to_vec()));
                    input = &[];
                }
                TunnResult::WriteToTunnelV4(packet, _) => {
                    peer.endpoint = Some(src);
                    match parse_ipv4_addrs(packet) {
                        Some((pkt_src, pkt_dst)) => {
                            let spoofed = pkt_src != peer.device.tunnel_ip;
                            let allowed = !spoofed
                                && matches!(
                                    self.policy.decide(
                                        peer.device.user_id,
                                        peer.device.device_id,
                                        IpAddr::V4(pkt_dst),
                                        now,
                                    ),
                                    Decision::Allow { .. }
                                );
                            let action = if allowed { Action::Allow } else { Action::Deny };
                            self.audit.record(
                                Bucket::new(
                                    now as u64,
                                    self.policy.audit_window.unwrap_or(DEFAULT_WINDOW),
                                    peer.device.user_id,
                                    pkt_dst.into(),
                                    action,
                                ),
                                packet.len(),
                            );
                            if allowed {
                                self.stats.rx_packets += 1;
                                actions.push(RouterAction::SendTun(packet.to_vec()));
                            } else if spoofed {
                                self.stats.dropped_spoof += 1;
                            } else {
                                self.stats.dropped_policy += 1;
                            }
                        }
                        _ => {
                            self.stats.dropped_spoof += 1;
                        }
                    }
                    break;
                }
                TunnResult::WriteToTunnelV6(_, _) => {
                    // Only public IPv4 targets are currently authorized.
                    self.stats.dropped_policy += 1;
                    break;
                }
            }
        }
        actions
    }

    /// Process one return IPv4 packet read from the gateway TUN interface.
    pub fn handle_tun(&mut self, packet: &[u8], now: i64) -> Option<(SocketAddr, Vec<u8>)> {
        let (pkt_src, pkt_dst) = parse_ipv4_addrs(packet)?;
        let &idx = self.by_tunnel_ip.get(&pkt_dst)?;
        let peer = self.peers.get_mut(&idx)?;
        let endpoint = peer.endpoint?;

        // Re-check policy on the return path so revocation/expiration drops both directions.
        let allowed = matches!(
            self.policy.decide(
                peer.device.user_id,
                peer.device.device_id,
                IpAddr::V4(pkt_src),
                now,
            ),
            Decision::Allow { .. }
        );
        // The remote IP remains the destination dimension even on the return path.
        let action = if allowed { Action::Allow } else { Action::Deny };
        self.audit.record(
            Bucket::new(
                now as u64,
                self.policy.audit_window.unwrap_or(DEFAULT_WINDOW),
                peer.device.user_id,
                pkt_src.into(),
                action,
            ),
            packet.len(),
        );
        if !allowed {
            self.stats.dropped_policy += 1;
            return None;
        }

        let mut out = [0u8; MAX_PACKET];
        match peer.tunn.encapsulate(packet, &mut out) {
            TunnResult::WriteToNetwork(enc) => {
                self.stats.tx_packets += 1;
                Some((endpoint, enc.to_vec()))
            }
            _ => None,
        }
    }

    /// Advance WireGuard timers for all active peers. Call roughly every 250ms.
    pub fn tick_timers(&mut self) -> Vec<(SocketAddr, Vec<u8>)> {
        let mut out = [0u8; MAX_PACKET];
        let mut sends = Vec::new();
        for peer in self.peers.values_mut() {
            let Some(endpoint) = peer.endpoint else {
                continue;
            };
            if let TunnResult::WriteToNetwork(pkt) = peer.tunn.update_timers(&mut out) {
                sends.push((endpoint, pkt.to_vec()));
            }
        }
        sends
    }

    /// Reset handshake rate-limiter window. Call once per second.
    pub fn reset_rate_limiter(&self) {
        self.rate_limiter.reset_count();
    }
}

pub fn parse_ipv4_addrs(packet: &[u8]) -> Option<(Ipv4Addr, Ipv4Addr)> {
    if packet.len() < 20 || (packet[0] >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(packet[0] & 0x0f) * 4;
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if ihl < 20 || total_len < ihl || total_len != packet.len() {
        return None;
    }
    let src = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    Some((src, dst))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;
    use sqlx::{Connection, SqliteConnection};

    fn initiation(tunnel: &mut Tunn) -> Vec<u8> {
        let mut buf = [0; MAX_PACKET];
        let TunnResult::WriteToNetwork(packet) = tunnel.format_handshake_initiation(&mut buf, true)
        else {
            panic!("expected initiation");
        };
        packet.to_vec()
    }

    fn udp_reply(actions: &[RouterAction], expected: SocketAddr) -> &[u8] {
        let [RouterAction::SendUdp(dst, reply)] = actions else {
            panic!("expected one UDP reply");
        };
        assert_eq!(*dst, expected);
        reply
    }

    #[test]
    fn verifies_mac_and_challenges_before_peer_lookup() {
        let mut gateway = GatewayEngine::new(StaticSecret::random_from_rng(OsRng));
        gateway.rate_limiter = RateLimiter::new(&gateway.public, 0);
        let addr = "192.0.2.1:1000".parse().unwrap();
        let mut client = Tunn::new(
            StaticSecret::random_from_rng(OsRng),
            gateway.public,
            None,
            None,
            1,
            None,
        );
        let mut init = initiation(&mut client);
        let actions = gateway.handle_udp(addr, &init, 0);
        assert!(matches!(
            Tunn::parse_incoming_packet(udp_reply(&actions, addr)),
            Ok(Packet::PacketCookieReply(_))
        ));
        let mac1_offset = init.len() - 32;
        init[mac1_offset] ^= 1;
        assert!(gateway.handle_udp(addr, &init, 0).is_empty());
        assert_eq!(gateway.stats.dropped_unknown_peer, 0);
    }

    #[tokio::test]
    async fn only_authenticated_traffic_moves_endpoint() -> anyhow::Result<()> {
        let mut gateway = GatewayEngine::new(StaticSecret::random_from_rng(OsRng));
        gateway.rate_limiter = RateLimiter::new(&gateway.public, 1);
        let secret = StaticSecret::random_from_rng(OsRng);
        let key = PublicKey::from(&secret);
        let mut db = SqliteConnection::connect("sqlite::memory:").await?;
        sqlx::migrate!("../outpost-server/migrations")
            .run(&mut db)
            .await?;
        sqlx::query("INSERT INTO users(id,issuer,subject) VALUES (1,'test','one')")
            .execute(&mut db)
            .await?;
        sqlx::query("INSERT INTO devices(id,user_id,public_key,registered_at) VALUES (1,1,?,0)")
            .bind(key.as_bytes().as_slice())
            .execute(&mut db)
            .await?;
        gateway.sync_policy(PolicySnapshot::load(&mut db).await?);
        let idx = gateway.by_pubkey[key.as_bytes()];
        let mut client = Tunn::new(secret, gateway.public, None, None, 1, None);
        let original = "192.0.2.1:1000".parse()?;
        let moved = "192.0.2.2:2000".parse()?;
        let mut buf = [0; MAX_PACKET];

        // A single handshake consumes exactly one slot, including decapsulation.
        let actions = gateway.handle_udp(original, &initiation(&mut client), 0);
        let TunnResult::WriteToNetwork(keepalive) =
            client.decapsulate(Some(original.ip()), udp_reply(&actions, original), &mut buf)
        else {
            panic!("expected handshake confirmation");
        };
        assert_eq!(gateway.peers[&idx].endpoint, Some(original));
        assert!(gateway.handle_udp(moved, keepalive, 0).is_empty());
        assert_eq!(gateway.peers[&idx].endpoint, Some(moved));

        // A challenge sent to a different address leaves the endpoint intact.
        let actions = gateway.handle_udp(original, &initiation(&mut client), 0);
        let cookie = udp_reply(&actions, original);
        assert!(matches!(
            Tunn::parse_incoming_packet(cookie),
            Ok(Packet::PacketCookieReply(_))
        ));
        assert_eq!(gateway.peers[&idx].endpoint, Some(moved));
        assert!(matches!(
            client.decapsulate(Some(original.ip()), cookie, &mut buf),
            TunnResult::Done
        ));
        let actions = gateway.handle_udp(original, &initiation(&mut client), 0);
        assert!(matches!(
            Tunn::parse_incoming_packet(udp_reply(&actions, original)),
            Ok(Packet::HandshakeResponse(_))
        ));
        assert_eq!(gateway.peers[&idx].endpoint, Some(original));

        // A cookie received in response to a gateway-initiated handshake
        // returns Done, but must not be mistaken for a keepalive.
        let init = initiation(&mut gateway.peers.get_mut(&idx).unwrap().tunn);
        let limiter = RateLimiter::new(&key, 0);
        let Err(TunnResult::WriteToNetwork(cookie)) =
            limiter.verify_packet(Some(moved.ip()), &init, &mut buf)
        else {
            panic!("expected challenge");
        };
        assert!(gateway.handle_udp(moved, cookie, 0).is_empty());
        assert_eq!(gateway.peers[&idx].endpoint, Some(original));
        Ok(())
    }
}
