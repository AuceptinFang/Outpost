//! Socket zero takes control packets. Linux delivers established data directly
//! to the socket for the peer's lane, independent of source address or port.
use anyhow::{Context, Result};
use outpost_gateway::router::LANES;
use socket2::{Domain, Socket, Type};
use std::net::{SocketAddr, UdpSocket};

pub(super) struct Sockets {
    pub control: UdpSocket,
    pub lanes: Vec<Option<UdpSocket>>,
}

fn bind(addr: SocketAddr) -> Result<UdpSocket> {
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, None)?;
    #[cfg(target_os = "linux")]
    socket.set_reuse_port(true)?;
    socket.set_nonblocking(true)?;
    // Both requests are capped by the host's net.core limits.
    socket.set_recv_buffer_size(1024 * 1024)?;
    socket.set_send_buffer_size(1024 * 1024)?;
    socket
        .bind(&addr.into())
        .with_context(|| format!("bind UDP {addr}"))?;
    Ok(socket.into())
}

pub(super) fn open(addr: SocketAddr) -> Result<Sockets> {
    let control = bind(addr)?;
    #[cfg(target_os = "linux")]
    let lanes = {
        let addr = control.local_addr()?;
        let sockets = (0..LANES)
            .map(|_| bind(addr).map(Some))
            .collect::<Result<Vec<_>>>()?;
        steer(&control).context("install WireGuard SO_REUSEPORT classifier")?;
        sockets
    };
    // Darwin has no Linux reuseport classifier. Demultiplex in userspace.
    #[cfg(not(target_os = "linux"))]
    let lanes = (0..LANES).map(|_| None).collect();
    Ok(Sockets { control, lanes })
}

#[cfg(target_os = "linux")]
fn steer(control: &UdpSocket) -> Result<()> {
    use nix::{
        libc::*,
        sys::socket::{setsockopt, sockopt::AttachReusePortCbpf},
    };
    // Classic reuseport filters see the UDP payload. WireGuard type 4 has a
    // little-endian receiver index at offset 4. Byte 4 rotates on rekey.
    const { assert!(LANES.is_power_of_two() && LANES <= 256) };
    let op = |code: u32, jt, k| sock_filter {
        code: code as u16,
        jt,
        jf: 0,
        k,
    };
    let mut program = [
        op(BPF_LD | BPF_W | BPF_ABS, 0, 0),
        op(BPF_JMP | BPF_JEQ | BPF_K, 1, 4 << 24),
        op(BPF_RET | BPF_K, 0, 0),
        op(BPF_LD | BPF_B | BPF_ABS, 0, 5),
        op(BPF_ALU | BPF_AND | BPF_K, 0, LANES as u32 - 1),
        op(BPF_ALU | BPF_ADD | BPF_K, 0, 1),
        op(BPF_RET | BPF_A, 0, 0),
    ];
    let filter = sock_fprog {
        len: program.len() as u16,
        filter: program.as_mut_ptr(),
    };
    setsockopt(control, AttachReusePortCbpf, &filter)?;
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn kernel_separates_data_on_the_same_udp_flow_and_preserves_control() -> Result<()> {
        let sockets = open("127.0.0.1:0".parse()?)?;
        let dst = sockets.control.local_addr()?;
        let sender = UdpSocket::bind("127.0.0.1:0")?;
        let send = |kind, session, lane| sender.send_to(&[kind, 0, 0, 0, session, lane, 0, 0], dst);
        // Overflow one receive queue before sending on every other lane.
        for _ in 0..10000 {
            send(4, 0, 0)?;
        }
        for i in 1..LANES {
            send(4, 255, i as u8 + 64)?;
        }
        for kind in 1..=3 {
            send(kind, 0, 1)?;
        }
        let mut buf = [0; 8];
        for kind in 1..=3 {
            sockets.control.recv(&mut buf)?;
            assert_eq!(buf[0], kind);
        }
        for (i, socket) in sockets.lanes.iter().enumerate() {
            socket.as_ref().unwrap().recv(&mut buf)?;
            assert_eq!(buf[5] as usize % LANES, i);
        }
        Ok(())
    }
}
