//! The privileged test passes one known probe through each OS boundary.
//! Arbitrary packets from TUN cannot be sent to the VM.
use super::{Message, Pair};
use anyhow::Result;

#[cfg(any(target_os = "linux", target_os = "macos"))]
use {
    super::packet::{BODY_SIZE, PORT},
    anyhow::{Context, ensure},
    socket2::SockRef,
    std::{
        io::ErrorKind,
        net::UdpSocket,
        num::NonZeroU32,
        thread,
        time::{Duration, Instant},
    },
    tun_rs::{DeviceBuilder, SyncDevice},
};

pub(super) enum Link {
    Memory,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    Tun {
        socket: UdpSocket,
        tun: SyncDevice,
    },
}

impl Link {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(super) fn open(pair: Pair) -> Result<Self> {
        let builder = DeviceBuilder::new()
            .ipv4(pair.local, 32, Some(pair.remote))
            .mtu(1280)
            .enable(true);
        // Point-to-point interfaces have a kernel-provided peer host route.
        // No additional route should be installed for the local address.
        #[cfg(target_os = "macos")]
        let builder = builder.associate_route(false);
        let tun = builder
            .build_sync()
            .context("create temporary point-to-point TUN")?;
        tun.set_nonblocking(true)?;
        let index = NonZeroU32::new(tun.if_index()?).context("invalid TUN index")?;
        let socket = UdpSocket::bind((pair.local, PORT)).context("bind lab UDP address")?;
        // Pin both directions to this interface. Never fall back to the default route.
        SockRef::from(&socket)
            .bind_device_by_index_v4(Some(index))
            .context("pin UDP to TUN")?;
        socket
            .connect((pair.remote, PORT))
            .context("connect to lab peer via TUN")?;
        socket.set_read_timeout(Some(Duration::from_millis(500)))?;
        super::progress(format_args!(
            "TUN {} {} {}/32",
            tun.name()?,
            pair.local,
            pair.remote
        ))?;
        Ok(Self::Tun { socket, tun })
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    pub(super) fn open(_pair: Pair) -> Result<Self> {
        anyhow::bail!("lab-tun only supports macOS and Linux")
    }

    pub(super) fn outbound(&self, pair: Pair, probe: Message) -> Result<Vec<u8>> {
        match self {
            Self::Memory => Ok(pair.encode(probe).to_vec()),
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            Self::Tun { socket, tun } => {
                socket.send(&probe.bytes())?;
                let start = Instant::now();
                let mut packet = [0; 2048];
                loop {
                    ensure!(
                        start.elapsed() < Duration::from_millis(500),
                        "no matching OS datagram on TUN"
                    );
                    match tun.recv(&mut packet) {
                        Ok(n) if pair.decode(&packet[..n]) == Some(probe) => {
                            return Ok(packet[..n].to_vec());
                        }
                        Ok(_) => continue,
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(2))
                        }
                        Err(e) => return Err(e.into()),
                    }
                }
            }
        }
    }

    pub(super) fn inbound(&self, pair: Pair, packet: &[u8]) -> Result<Option<Message>> {
        let Some(probe) = pair.reversed().decode(packet) else {
            return Ok(None);
        };
        match self {
            Self::Memory => (),
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            Self::Tun { socket, tun } => {
                // Reject anything except the fixed peer, UDP ports and message format
                // before giving the packet to the host's network stack.
                ensure!(tun.send(packet)? == packet.len(), "short TUN write");
                let mut bytes = [0u8; BODY_SIZE + 1];
                let n = socket.recv(&mut bytes).context("receive probe from TUN")?;
                ensure!(
                    Message::parse(&bytes[..n]) == Some(probe),
                    "unexpected OS datagram"
                );
            }
        }
        Ok(Some(probe))
    }
}
