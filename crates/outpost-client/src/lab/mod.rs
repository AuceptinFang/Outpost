//! One temporary WireGuard identity and a bounded two-host echo experiment.
mod link;
mod packet;
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use boringtun::{
    noise::{Tunn, TunnResult, errors::WireGuardError},
    x25519::{PublicKey, StaticSecret},
};
use link::Link;
use packet::{Message, Pair};
use rand_core::{OsRng, RngCore};
use std::{
    io::{self, ErrorKind, Write},
    net::{SocketAddr, UdpSocket},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

fn progress(line: std::fmt::Arguments<'_>) -> Result<()> {
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{line}")?;
    stdout.flush()?;
    Ok(())
}

fn read_public_key() -> Result<(String, mpsc::Receiver<String>)> {
    let (tx, rx) = mpsc::sync_channel(1);
    thread::spawn(move || {
        for line in io::stdin().lines().take(2) {
            let Ok(text) = line else { break };
            if tx.send(text).is_err() {
                break;
            }
        }
    });
    let key = rx
        .recv_timeout(Duration::from_secs(300))
        .context("missing VM public key")?;
    Ok((key, rx))
}

pub fn run(role: &str, address: &str, tun_key: Option<&str>) -> Result<()> {
    let pair = Pair::for_role(role)?;
    let endpoint = address
        .parse::<SocketAddr>()
        .context("expected VM IP:port")?;
    ensure!(
        endpoint.ip() != pair.local && endpoint.ip() != pair.remote,
        "VM endpoint cannot use an inner address"
    );
    let secret = StaticSecret::random_from_rng(OsRng);
    let public = PublicKey::from(&secret);
    progress(format_args!(
        "PUBLIC_KEY {}",
        STANDARD.encode(public.as_bytes())
    ))?;
    let (key, commands, limit) = match tun_key {
        Some(key) => (key.to_owned(), None, Duration::from_secs(30 * 60)),
        None => {
            let (key, rx) = read_public_key()?;
            (key, Some(rx), Duration::from_secs(120))
        }
    };
    let mut tunnel = Tunnel::new(endpoint, secret, &key)?;
    let mut random = [0; 16];
    OsRng.fill_bytes(&mut random);
    let nonce = u128::from_be_bytes(random);
    progress(format_args!("READY {role} {nonce:032x}"))?;
    let start = Instant::now();
    let mut next_probe = start;
    let mut echoed = None;
    let mut passed = false;
    let mut completed = None;
    let mut active = false;
    let mut link = Link::Memory;
    // Wait for proof of the gateway's identity before creating any interface.
    tunnel.initiate()?;
    while start.elapsed() < limit {
        if let Some(rx) = &commands {
            match rx.try_recv() {
                Err(mpsc::TryRecvError::Empty) => (),
                Err(mpsc::TryRecvError::Disconnected) => break,
                Ok(line) if line.trim() == "stop" => break,
                Ok(_) => bail!("expected stop"),
            }
        }
        let incoming = tunnel.poll(pair, &link)?;
        if !active {
            if tunnel.wg.time_since_last_handshake().is_none() {
                continue;
            }
            progress(format_args!("HANDSHAKE {role}"))?;
            if tun_key.is_some() {
                link = Link::open(pair)?;
            }
            active = true;
        }
        if !passed && Instant::now() >= next_probe {
            tunnel.send(&link.outbound(pair, Message::Request(nonce))?)?;
            next_probe = Instant::now() + Duration::from_secs(1);
        }
        match incoming {
            Some(Message::Request(id)) => {
                tunnel.send(&link.outbound(pair, Message::Reply(id))?)?;
                if echoed != Some(id) {
                    progress(format_args!("ECHO {role} {id:032x}"))?;
                    echoed = Some(id);
                }
            }
            Some(Message::Reply(id)) if id == nonce && !passed => {
                progress(format_args!("PASS {role} {nonce:032x}"))?;
                passed = true;
            }
            _ => (),
        }
        if passed
            && echoed.is_some()
            && tun_key.is_some()
            && completed.get_or_insert_with(Instant::now).elapsed() >= Duration::from_secs(5)
        {
            break;
        }
    }
    ensure!(passed && echoed.is_some(), "incomplete bidirectional test");
    Ok(())
}

struct Tunnel {
    wg: Tunn,
    socket: UdpSocket,
    endpoint: SocketAddr,
}

impl Tunnel {
    fn new(endpoint: SocketAddr, secret: StaticSecret, key: &str) -> Result<Self> {
        let public: [u8; 32] = STANDARD
            .decode(key.trim())?
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid VM public key length"))?;
        let peer = PublicKey::from(public);
        ensure!(
            secret.diffie_hellman(&peer).was_contributory(),
            "invalid VM public key"
        );
        let socket = UdpSocket::bind(if endpoint.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        })?;
        socket.connect(endpoint)?;
        socket.set_read_timeout(Some(Duration::from_millis(80)))?;
        Ok(Self {
            wg: Tunn::new(secret, peer, None, None, 1, None),
            socket,
            endpoint,
        })
    }

    fn initiate(&mut self) -> Result<()> {
        let mut output = [0; 2048];
        let result = self.wg.format_handshake_initiation(&mut output, true);
        Self::transmit(&self.socket, result)
    }

    fn send(&mut self, packet: &[u8]) -> Result<()> {
        let mut output = [0; 2048];
        let result = self.wg.encapsulate(packet, &mut output);
        Self::transmit(&self.socket, result)
    }

    fn transmit(socket: &UdpSocket, result: TunnResult<'_>) -> Result<()> {
        match result {
            TunnResult::Done => (),
            TunnResult::WriteToNetwork(packet) => {
                socket.send(packet)?;
            }
            TunnResult::Err(e) => bail!("WireGuard: {e:?}"),
            _ => bail!("unexpected WireGuard timer or send result"),
        }
        Ok(())
    }

    fn poll(&mut self, pair: Pair, link: &Link) -> Result<Option<Message>> {
        let mut input = [0; 2048];
        let mut output = [0; 2048];
        match self.wg.update_timers(&mut output) {
            TunnResult::Err(WireGuardError::ConnectionExpired) => self.initiate()?,
            result => Self::transmit(&self.socket, result)?,
        }
        let size = match self.socket.recv(&mut input) {
            Ok(n) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock
                        | ErrorKind::TimedOut
                        | ErrorKind::Interrupted
                        | ErrorKind::ConnectionRefused
                ) =>
            {
                return Ok(None);
            }
            Err(e) => return Err(e.into()),
        };
        let mut data = &input[..size];
        loop {
            match self
                .wg
                .decapsulate(Some(self.endpoint.ip()), data, &mut output)
            {
                TunnResult::WriteToNetwork(packet) => {
                    self.socket.send(packet)?;
                    data = &[];
                }
                TunnResult::WriteToTunnelV4(packet, _) => {
                    return link.inbound(pair, packet);
                }
                _ => return Ok(None),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn network(result: TunnResult<'_>) -> &[u8] {
        let TunnResult::WriteToNetwork(packet) = result else {
            panic!("expected encrypted datagram")
        };
        packet
    }

    #[test]
    fn memory_link_accepts_only_authenticated_peer_direction() -> Result<()> {
        let pair = Pair::for_role("mac")?;
        let sk = StaticSecret::random_from_rng(OsRng);
        let vm_sk = StaticSecret::random_from_rng(OsRng);
        let mut vm = Tunn::new(vm_sk.clone(), PublicKey::from(&sk), None, None, 2, None);
        let mut client = Tunn::new(sk, PublicKey::from(&vm_sk), None, None, 1, None);
        let (mut a, mut b) = ([0; 2048], [0; 2048]);
        let init = network(client.format_handshake_initiation(&mut a, true));
        let response = network(vm.decapsulate(None, init, &mut b));
        let confirm = network(client.decapsulate(None, response, &mut a));
        assert!(matches!(
            vm.decapsulate(None, confirm, &mut b),
            TunnResult::Done
        ));

        let message = Message::Reply(123);
        for (direction, expected) in [(pair.reversed(), Some(message)), (pair, None)] {
            let data = network(vm.encapsulate(&direction.encode(message), &mut a));
            let TunnResult::WriteToTunnelV4(packet, _) = client.decapsulate(None, data, &mut b)
            else {
                panic!("expected IPv4")
            };
            assert_eq!(Link::Memory.inbound(pair, packet)?, expected);
        }
        Ok(())
    }
}
