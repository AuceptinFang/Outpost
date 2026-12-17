//! Fixed-size test messages. No generic IP forwarding or user-supplied payloads.
use smoltcp::{
    phy::ChecksumCapabilities,
    wire::{IPV4_HEADER_LEN, IpProtocol, Ipv4Packet, Ipv4Repr, UDP_HEADER_LEN, UdpPacket, UdpRepr},
};
use std::net::Ipv4Addr;

pub const PORT: u16 = 41414;
const MAC: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 11);
const ARCH: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 12);
pub const BODY_SIZE: usize = 20;
const PACKET_SIZE: usize = IPV4_HEADER_LEN + UDP_HEADER_LEN + BODY_SIZE;
const UDP: UdpRepr = UdpRepr {
    src_port: PORT,
    dst_port: PORT,
};

#[derive(Clone, Copy)]
pub struct Pair {
    pub local: Ipv4Addr,
    pub remote: Ipv4Addr,
}

impl Pair {
    pub fn for_role(role: &str) -> anyhow::Result<Self> {
        match role {
            "mac" => Ok(Self {
                local: MAC,
                remote: ARCH,
            }),
            "arch" => Ok(Self {
                local: ARCH,
                remote: MAC,
            }),
            _ => anyhow::bail!("expected role mac or arch"),
        }
    }

    pub fn reversed(self) -> Self {
        Self {
            local: self.remote,
            remote: self.local,
        }
    }

    pub fn encode(self, msg: Message) -> [u8; PACKET_SIZE] {
        let mut bytes = [0; PACKET_SIZE];
        let checksums = ChecksumCapabilities::default();
        let mut ip = Ipv4Packet::new_unchecked(&mut bytes[..]);
        Ipv4Repr {
            src_addr: self.local,
            dst_addr: self.remote,
            next_header: IpProtocol::Udp,
            hop_limit: 64,
            payload_len: UDP_HEADER_LEN + BODY_SIZE,
        }
        .emit(&mut ip, &checksums);
        UDP.emit(
            &mut UdpPacket::new_unchecked(ip.payload_mut()),
            &self.local.into(),
            &self.remote.into(),
            BODY_SIZE,
            |data| data.copy_from_slice(&msg.bytes()),
            &checksums,
        );
        bytes
    }

    pub fn decode(self, bytes: &[u8]) -> Option<Message> {
        if bytes.len() != PACKET_SIZE {
            return None;
        }
        let checksums = ChecksumCapabilities::default();
        let ip = Ipv4Packet::new_checked(bytes).ok()?;
        let header = Ipv4Repr::parse(&ip, &checksums).ok()?;
        if header.src_addr != self.local
            || header.dst_addr != self.remote
            || header.next_header != IpProtocol::Udp
            || ip.total_len() as usize != PACKET_SIZE
        {
            return None;
        }
        let udp = UdpPacket::new_checked(ip.payload()).ok()?;
        let ports =
            UdpRepr::parse(&udp, &self.local.into(), &self.remote.into(), &checksums).ok()?;
        if ports != UDP || udp.checksum() == 0 {
            return None;
        }
        Message::parse(udp.payload())
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Message {
    Request(u128),
    Reply(u128),
}

impl Message {
    pub fn bytes(self) -> [u8; BODY_SIZE] {
        let (tag, nonce) = match self {
            Self::Request(n) => (b"OP1?", n),
            Self::Reply(n) => (b"OP1!", n),
        };
        let mut body = [0; BODY_SIZE];
        body[..4].copy_from_slice(tag);
        body[4..].copy_from_slice(&nonce.to_be_bytes());
        body
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let nonce = u128::from_be_bytes(bytes.get(4..)?.try_into().ok()?);
        match &bytes[..4] {
            b"OP1?" => Some(Self::Request(nonce)),
            b"OP1!" => Some(Self::Reply(nonce)),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_expected_pair_and_payload() {
        let pair = Pair::for_role("arch").unwrap();
        let msg = Message::Request(9912);
        let mut bytes = pair.encode(msg);
        assert_eq!(pair.decode(&bytes), Some(msg));
        assert_eq!(pair.reversed().decode(&bytes), None);
        assert_eq!(pair.decode(&bytes[..47]), None);
        bytes[46] ^= 1;
        assert_eq!(pair.decode(&bytes), None);
        assert_eq!(Message::parse(&[0; BODY_SIZE]), None);
    }
}
