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
    rate_limiter: Arc<RateLimiter>,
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
        let rate_limiter = Arc::new(RateLimiter::new(&public, HANDSHAKE_RATE_LIMIT));
        Self {
            secret,
            public,
            rate_limiter,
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
                Some(self.rate_limiter.clone()),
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
        let Ok(parsed) = Tunn::parse_incoming_packet(datagram) else {
            return actions;
        };
        let peer_idx = match parsed {
            Packet::HandshakeInit(init) => {
                let Ok(half) = parse_handshake_anon(&self.secret, &self.public, &init) else {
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

        let mut out = [0u8; MAX_PACKET];
        let mut input = datagram;
        loop {
            match peer.tunn.decapsulate(Some(src.ip()), input, &mut out) {
                TunnResult::Done => {
                    peer.endpoint = Some(src);
                    break;
                }
                TunnResult::Err(_) => break,
                TunnResult::WriteToNetwork(reply) => {
                    peer.endpoint = Some(src);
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
