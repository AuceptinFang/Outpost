//! Client-side WireGuard data plane: TUN lifecycle, dynamic CIDR route
//! reconciliation, and BoringTun packet forwarding for `outpostd`.
use crate::TunnelStatus;
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use boringtun::{
    noise::{Tunn, TunnResult, errors::WireGuardError},
    x25519::{PublicKey, StaticSecret},
};
use ipnet::{IpNet, Ipv4Net};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use outpost_protocol::device::GATEWAY_TUNNEL_IP;
use outpost_protocol::{
    Range,
    device::{DeviceConfig, Scope, TUNNEL_MTU, tunnel_ipv4},
    is_public,
};
use rand_core::{OsRng, RngCore};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::watch;

const MAX_PACKET: usize = 2048;
const KEEPALIVE_SECS: u16 = 25;
// A restarted exit has lost every session, and WireGuard alone notices only
// after 15 s. Unanswered traffic probes it with a new handshake sooner.
const STALL: Duration = Duration::from_secs(2);
const PROBE_INTERVAL: Duration = Duration::from_secs(10);

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

/// Parse IPv4 source and destination addresses from a raw IPv4 packet.
pub fn parse_ipv4_addrs(packet: &[u8]) -> Option<(Ipv4Addr, Ipv4Addr)> {
    if packet.len() < 20 || (packet[0] >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(packet[0] & 0x0f) * 4;
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if ihl < 20 || total_len < ihl || total_len != packet.len() {
        return None;
    }
    Some((
        Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]),
        Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]),
    ))
}

/// Convert active scopes into non-overlapping public IPv4 routes, excluding
/// `gateway_ip` so WireGuard UDP traffic never loops back into TUN.
pub fn compute_routes(scopes: &[Scope], now: i64, gateway_ip: IpAddr) -> BTreeSet<Ipv4Net> {
    let mut routes = BTreeSet::new();
    for scope in scopes {
        if scope.expires_at <= now {
            continue;
        }
        let Ok(net) = scope.cidr.parse::<Ipv4Net>() else {
            continue;
        };
        let range = Range::new(IpNet::V4(net));
        if !is_public(&range) {
            continue;
        }
        for sub in range.exclude_host(gateway_ip) {
            if let IpNet::V4(v4) = sub.net() {
                routes.insert(v4);
            }
        }
    }
    routes
}

#[derive(Debug, PartialEq, Eq)]
pub enum ClientAction {
    SendUdp(Vec<u8>),
    SendTun(Vec<u8>),
}

/// Pure-Rust WireGuard + scope filter state machine for one client session.
pub struct ClientTunnel {
    wg: Tunn,
    tunnel_ip: Ipv4Addr,
    routes: BTreeSet<Ipv4Net>,
    tx_packets: u64,
    rx_packets: u64,
    unanswered_since: Option<Instant>,
    unanswered: u32,
    last_probe: Option<Instant>,
}

impl ClientTunnel {
    pub fn new(
        secret: StaticSecret,
        gateway_public: PublicKey,
        tunnel_ip: Ipv4Addr,
    ) -> Result<Self> {
        ensure!(
            secret.diffie_hellman(&gateway_public).was_contributory(),
            "出口公钥无效"
        );
        let index = (OsRng.next_u32() >> 8).max(1);
        let wg = Tunn::new(
            secret,
            gateway_public,
            None,
            Some(KEEPALIVE_SECS),
            index,
            None,
        );
        Ok(Self {
            wg,
            tunnel_ip,
            routes: BTreeSet::new(),
            tx_packets: 0,
            rx_packets: 0,
            unanswered_since: None,
            unanswered: 0,
            last_probe: None,
        })
    }

    pub fn set_routes(&mut self, routes: BTreeSet<Ipv4Net>) {
        self.routes = routes;
    }

    pub fn routes(&self) -> &BTreeSet<Ipv4Net> {
        &self.routes
    }

    pub fn handshake_age_seconds(&self) -> Option<u64> {
        self.wg.time_since_last_handshake().map(|d| d.as_secs())
    }

    pub fn tx_packets(&self) -> u64 {
        self.tx_packets
    }

    pub fn rx_packets(&self) -> u64 {
        self.rx_packets
    }

    pub fn initiate(&mut self) -> Result<Option<Vec<u8>>> {
        let mut out = [0u8; MAX_PACKET];
        match self.wg.format_handshake_initiation(&mut out, true) {
            TunnResult::Done => Ok(None),
            TunnResult::WriteToNetwork(pkt) => Ok(Some(pkt.to_vec())),
            TunnResult::Err(e) => bail!("WireGuard handshake: {e:?}"),
            _ => bail!("unexpected WireGuard handshake result"),
        }
    }

    /// Filter and encapsulate one outbound IPv4 packet read from TUN.
    pub fn handle_outbound(&mut self, packet: &[u8]) -> Result<Option<Vec<u8>>> {
        let Some((src, dst)) = parse_ipv4_addrs(packet) else {
            return Ok(None);
        };
        if src != self.tunnel_ip || !self.routes.iter().any(|net| net.contains(&dst)) {
            return Ok(None);
        }
        let mut out = [0u8; MAX_PACKET];
        match self.wg.encapsulate(packet, &mut out) {
            TunnResult::Done => Ok(None),
            TunnResult::WriteToNetwork(pkt) => {
                self.tx_packets += 1;
                // A lone last ACK is not a stall; a restarted exit sees retries.
                self.unanswered_since.get_or_insert_with(Instant::now);
                self.unanswered += 1;
                Ok(Some(pkt.to_vec()))
            }
            TunnResult::Err(e) => bail!("WireGuard encapsulate: {e:?}"),
            _ => Ok(None),
        }
    }

    /// Decapsulate one inbound UDP datagram from the gateway.
    pub fn handle_inbound(&mut self, src_ip: IpAddr, datagram: &[u8]) -> Result<Vec<ClientAction>> {
        let mut actions = Vec::new();
        let mut out = [0u8; MAX_PACKET];
        let mut input = datagram;
        loop {
            match self.wg.decapsulate(Some(src_ip), input, &mut out) {
                TunnResult::Done | TunnResult::Err(_) => break,
                TunnResult::WriteToNetwork(pkt) => {
                    actions.push(ClientAction::SendUdp(pkt.to_vec()));
                    input = &[];
                }
                TunnResult::WriteToTunnelV4(pkt, _) => {
                    if let Some((_, dst)) = parse_ipv4_addrs(pkt)
                        && dst == self.tunnel_ip
                    {
                        self.rx_packets += 1;
                        self.unanswered_since = None;
                        self.unanswered = 0;
                        actions.push(ClientAction::SendTun(pkt.to_vec()));
                    }
                    break;
                }
                TunnResult::WriteToTunnelV6(_, _) => break,
            }
        }
        Ok(actions)
    }

    pub fn tick_timers(&mut self) -> Result<Option<Vec<u8>>> {
        self.tick_timers_at(Instant::now())
    }

    fn tick_timers_at(&mut self, now: Instant) -> Result<Option<Vec<u8>>> {
        if self.unanswered >= 2
            && self.unanswered_since.is_some_and(|t| now >= t + STALL)
            && self.last_probe.is_none_or(|t| now >= t + PROBE_INTERVAL)
        {
            // Probe again only for traffic sent after this probe.
            self.last_probe = Some(now);
            self.unanswered_since = None;
            self.unanswered = 0;
            return self.initiate();
        }
        let mut out = [0u8; MAX_PACKET];
        match self.wg.update_timers(&mut out) {
            TunnResult::Done => Ok(None),
            TunnResult::WriteToNetwork(pkt) => Ok(Some(pkt.to_vec())),
            TunnResult::Err(WireGuardError::ConnectionExpired) => self.initiate(),
            TunnResult::Err(e) => bail!("WireGuard timer: {e:?}"),
            _ => Ok(None),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
struct SessionSpec {
    endpoint: String,
    gateway_key: [u8; 32],
    tunnel_ip: Ipv4Addr,
    secret: [u8; 32],
}

#[derive(Clone)]
struct ScopeUpdate {
    scopes: Vec<Scope>,
    /// Offset `server_time - local_time` at last sync to avoid clock skew.
    clock_offset: i64,
}

impl ScopeUpdate {
    fn current_time(&self) -> i64 {
        now_unix().saturating_add(self.clock_offset)
    }

    fn has_active_scopes(&self) -> bool {
        let now = self.current_time();
        self.scopes
            .iter()
            .any(|s| s.expires_at > now && s.is_ipv4())
    }
}

struct RunningSession {
    spec: SessionSpec,
    tx: watch::Sender<ScopeUpdate>,
    stop: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

async fn join_worker(mut task: tokio::task::JoinHandle<()>, grace: Duration) {
    // Dropping a timed-out JoinHandle would leave the old worker running.
    let result = match tokio::time::timeout(grace, &mut task).await {
        Ok(result) => result,
        Err(_) => {
            task.abort();
            task.await
        }
    };
    if let Err(err) = result
        && !err.is_cancelled()
    {
        eprintln!("隧道任务异常退出: {err}");
    }
}

/// Manages the asynchronous TUN + WireGuard worker task inside `outpostd`.
pub struct TunnelManager {
    enabled: bool,
    shared: Arc<Mutex<TunnelStatus>>,
    running: Option<RunningSession>,
}

impl TunnelManager {
    pub fn new(enabled: bool) -> Self {
        let state = if enabled { "idle" } else { "disabled" };
        Self {
            enabled,
            shared: Arc::new(Mutex::new(TunnelStatus {
                state: state.into(),
                ..Default::default()
            })),
            running: None,
        }
    }

    pub fn status(&self) -> TunnelStatus {
        self.shared.lock().unwrap().clone()
    }

    /// Reconcile tunnel state with the latest synced `DeviceConfig`.
    pub async fn apply(&mut self, config: Option<&DeviceConfig>, secret: Option<[u8; 32]>) {
        if !self.enabled {
            return;
        }
        let (Some(cfg), Some(secret)) = (config, secret) else {
            self.stop().await;
            return;
        };
        let Some(gateway) = &cfg.gateway else {
            self.stop().await;
            return;
        };
        let update = ScopeUpdate {
            scopes: cfg.scopes.clone(),
            clock_offset: cfg.server_time.saturating_sub(now_unix()),
        };
        if !update.has_active_scopes() {
            self.stop().await;
            return;
        }

        let tunnel_ip = match cfg
            .tunnel_ip
            .as_deref()
            .and_then(|s| s.parse::<Ipv4Addr>().ok())
            .or_else(|| tunnel_ipv4(cfg.device_id))
        {
            Some(ip) => ip,
            None => {
                self.stop().await;
                self.set_error("无法为当前设备分配隧道地址");
                return;
            }
        };

        let gateway_key: [u8; 32] = match STANDARD
            .decode(&gateway.public_key)
            .ok()
            .and_then(|b| b.try_into().ok())
        {
            Some(key) => key,
            None => {
                self.stop().await;
                self.set_error("出口公钥格式无效");
                return;
            }
        };

        let spec = SessionSpec {
            endpoint: gateway.endpoint.clone(),
            gateway_key,
            tunnel_ip,
            secret,
        };

        if let Some(running) = &self.running
            && running.spec == spec
            && !running.task.is_finished()
            && running.tx.send(update.clone()).is_ok()
        {
            return;
        }

        self.stop().await;

        let (tx, rx) = watch::channel(update);
        let (stop_tx, stop_rx) = watch::channel(false);
        let shared = self.shared.clone();
        *shared.lock().unwrap() = TunnelStatus {
            state: "connecting".into(),
            tunnel_ip: Some(tunnel_ip.to_string()),
            gateway_endpoint: Some(spec.endpoint.clone()),
            ..Default::default()
        };
        let worker_spec = spec.clone();
        let task = tokio::spawn(async move {
            #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
            let result = run_tunnel(worker_spec, rx, stop_rx, shared.clone()).await;
            #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
            let result: Result<()> = {
                let _ = (worker_spec, rx, stop_rx);
                Err(anyhow::anyhow!("当前平台暂未启用透明隧道"))
            };
            if let Err(err) = result {
                let mut st = shared.lock().unwrap();
                st.state = "error".into();
                st.error = Some(err.to_string());
                st.routes.clear();
            }
        });

        self.running = Some(RunningSession {
            spec,
            tx,
            stop: stop_tx,
            task,
        });
    }

    pub async fn stop(&mut self) {
        if let Some(running) = self.running.take() {
            let _ = running.stop.send(true);
            join_worker(running.task, Duration::from_secs(3)).await;
        }
        if self.enabled {
            *self.shared.lock().unwrap() = TunnelStatus {
                state: "idle".into(),
                ..Default::default()
            };
        }
    }

    fn set_error(&self, message: &str) {
        *self.shared.lock().unwrap() = TunnelStatus {
            state: "error".into(),
            error: Some(message.into()),
            ..Default::default()
        };
    }
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
struct TunReader {
    interrupt: Arc<tun_rs::InterruptEvent>,
    packets: tokio::sync::mpsc::Receiver<Vec<u8>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
impl Drop for TunReader {
    fn drop(&mut self) {
        // The reader can be waiting on either a full channel or a blocking TUN read.
        self.packets.close();
        if let Err(err) = self.interrupt.trigger() {
            eprintln!("中断 TUN 读取失败: {err}");
        }
        if let Some(thread) = self.thread.take()
            && thread.join().is_err()
        {
            eprintln!("TUN 读取线程异常退出");
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
struct RouteTable {
    #[cfg_attr(target_os = "windows", allow(dead_code))]
    interface: String,
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    if_index: u32,
    installed: BTreeSet<Ipv4Net>,
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
impl RouteTable {
    fn new(interface: String, if_index: u32) -> Self {
        Self {
            interface,
            if_index,
            installed: BTreeSet::new(),
        }
    }

    // Only remove routes we added successfully. Never replace a conflicting route.
    fn reconcile(&mut self, desired: &BTreeSet<Ipv4Net>) -> Result<()> {
        let to_remove: Vec<Ipv4Net> = self.installed.difference(desired).copied().collect();
        for net in to_remove {
            delete_route(&self.interface, self.if_index, net)?;
            self.installed.remove(&net);
        }
        let to_add: Vec<Ipv4Net> = desired.difference(&self.installed).copied().collect();
        for net in to_add {
            add_route(&self.interface, self.if_index, net)?;
            self.installed.insert(net);
        }
        Ok(())
    }
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
impl Drop for RouteTable {
    fn drop(&mut self) {
        for net in std::mem::take(&mut self.installed) {
            if let Err(err) = delete_route(&self.interface, self.if_index, net) {
                eprintln!("清理路由 {net} 失败: {err:#}");
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn add_route(iface: &str, _if_index: u32, net: Ipv4Net) -> Result<()> {
    let cidr = net.to_string();
    let status = std::process::Command::new("ip")
        .args(["-4", "route", "add", &cidr, "dev", iface])
        .status()
        .context("执行 ip route 失败")?;
    ensure!(status.success(), "添加路由 {cidr} 失败");
    Ok(())
}

#[cfg(target_os = "linux")]
fn delete_route(iface: &str, _if_index: u32, net: Ipv4Net) -> Result<()> {
    let cidr = net.to_string();
    let status = std::process::Command::new("ip")
        .args(["-4", "route", "del", &cidr, "dev", iface])
        .status()
        .with_context(|| format!("执行删除路由 {net} 失败"))?;
    ensure!(status.success(), "删除路由 {net} 失败 ({status})");
    Ok(())
}

#[cfg(target_os = "macos")]
fn add_route(iface: &str, _if_index: u32, net: Ipv4Net) -> Result<()> {
    let cidr = net.to_string();
    let status = std::process::Command::new("/sbin/route")
        .args(["-q", "-n", "add", "-net", &cidr, "-interface", iface])
        .status()
        .context("执行 /sbin/route 失败")?;
    ensure!(status.success(), "添加路由 {cidr} 失败");
    Ok(())
}

#[cfg(target_os = "macos")]
fn delete_route(iface: &str, _if_index: u32, net: Ipv4Net) -> Result<()> {
    let cidr = net.to_string();
    let status = std::process::Command::new("/sbin/route")
        .args(["-q", "-n", "delete", "-net", &cidr, "-interface", iface])
        .status()
        .with_context(|| format!("执行删除路由 {net} 失败"))?;
    ensure!(status.success(), "删除路由 {net} 失败 ({status})");
    Ok(())
}

#[cfg(target_os = "windows")]
fn windows_route_exe() -> std::path::PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    std::path::PathBuf::from(root)
        .join("System32")
        .join("route.exe")
}

#[cfg(target_os = "windows")]
fn add_route(_iface: &str, if_index: u32, net: Ipv4Net) -> Result<()> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let network = net.network().to_string();
    let mask = net.netmask().to_string();
    let index = if_index.to_string();
    let status = std::process::Command::new(windows_route_exe())
        .args([
            "ADD", &network, "MASK", &mask, "0.0.0.0", "METRIC", "5", "IF", &index,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .context("执行 route.exe 失败")?;
    ensure!(status.success(), "添加路由 {net} 失败");
    Ok(())
}

#[cfg(target_os = "windows")]
fn delete_route(_iface: &str, if_index: u32, net: Ipv4Net) -> Result<()> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let network = net.network().to_string();
    let mask = net.netmask().to_string();
    let index = if_index.to_string();
    let status = std::process::Command::new(windows_route_exe())
        .args(["DELETE", &network, "MASK", &mask, "0.0.0.0", "IF", &index])
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .with_context(|| format!("执行删除路由 {net} 失败"))?;
    ensure!(status.success(), "删除路由 {net} 失败 ({status})");
    Ok(())
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
async fn resolve_endpoint(raw: &str) -> Result<SocketAddr> {
    if let Ok(addr) = raw.parse::<SocketAddr>() {
        return Ok(addr);
    }
    let mut resolved = tokio::net::lookup_host(raw)
        .await
        .with_context(|| format!("解析出口地址 {raw} 失败"))?;
    let mut fallback = None;
    for addr in resolved.by_ref() {
        if addr.is_ipv4() {
            return Ok(addr);
        }
        if fallback.is_none() {
            fallback = Some(addr);
        }
    }
    fallback.with_context(|| format!("未解析到出口地址 {raw}"))
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
async fn run_tunnel(
    spec: SessionSpec,
    mut scopes_rx: watch::Receiver<ScopeUpdate>,
    mut stop_rx: watch::Receiver<bool>,
    shared: Arc<Mutex<TunnelStatus>>,
) -> Result<()> {
    use std::{io::ErrorKind, thread};
    use tokio::{net::UdpSocket, sync::mpsc, time};
    use tun_rs::{DeviceBuilder, InterruptEvent};

    let endpoint = resolve_endpoint(&spec.endpoint).await?;
    ensure!(
        endpoint.port() != 0 && !endpoint.ip().is_unspecified() && !endpoint.ip().is_multicast(),
        "出口地址无效"
    );

    let mut client = ClientTunnel::new(
        StaticSecret::from(spec.secret),
        PublicKey::from(spec.gateway_key),
        spec.tunnel_ip,
    )?;

    let udp = UdpSocket::bind(if endpoint.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .await
    .context("绑定本地 WireGuard UDP 端口失败")?;
    udp.connect(endpoint).await.context("连接出口 UDP 失败")?;

    #[cfg(target_os = "windows")]
    let builder = {
        let wintun = std::env::current_exe()
            .context("定位 outpostd.exe 路径失败")?
            .with_file_name("wintun.dll");
        ensure!(
            wintun.is_file(),
            "找不到 wintun.dll，请将其放在 outpostd.exe 同目录"
        );
        // Do not pass a destination gateway on Windows; tun-rs uses it to add a default route.
        DeviceBuilder::new()
            .name("Outpost")
            .wintun_file(wintun.to_string_lossy().into_owned())
            .ipv4(spec.tunnel_ip, 32, None::<Ipv4Addr>)
            .mtu(TUNNEL_MTU)
            .enable(true)
    };
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    let builder = {
        let builder = DeviceBuilder::new()
            .ipv4(spec.tunnel_ip, 32, Some(GATEWAY_TUNNEL_IP))
            .mtu(TUNNEL_MTU)
            .enable(true);
        #[cfg(target_os = "macos")]
        let builder = builder.associate_route(false);
        builder
    };
    let tun = Arc::new(builder.build_sync().context("创建系统 TUN 网卡失败")?);
    let iface = tun.name().context("获取 TUN 名称失败")?;
    let if_index = tun.if_index().context("获取 TUN 接口索引失败")?;

    let interrupt = Arc::new(InterruptEvent::new()?);
    let (tun_tx, tun_rx) = mpsc::channel::<Vec<u8>>(256);
    let reader_tun = tun.clone();
    let reader_int = interrupt.clone();
    let reader = thread::spawn(move || {
        let mut buf = [0u8; MAX_PACKET];
        loop {
            match reader_tun.recv_intr(&mut buf, &reader_int) {
                Ok(n) if n > 0 => {
                    if tun_tx.blocking_send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
                Ok(_) => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => break,
                Err(_) => break,
            }
        }
    });

    let mut reader = TunReader {
        interrupt,
        packets: tun_rx,
        thread: Some(reader),
    };
    let mut routes = RouteTable::new(iface.clone(), if_index);
    let initial = scopes_rx.borrow_and_update().clone();
    let desired = compute_routes(&initial.scopes, initial.current_time(), endpoint.ip());
    routes.reconcile(&desired)?;
    client.set_routes(desired);

    if let Some(pkt) = client.initiate()? {
        let _ = udp.send(&pkt).await;
    }

    let update_status = |client: &ClientTunnel| {
        let age = client.handshake_age_seconds();
        let mut st = shared.lock().unwrap();
        st.state = if age.is_some() {
            "connected"
        } else {
            "connecting"
        }
        .into();
        st.interface = Some(iface.clone());
        st.tunnel_ip = Some(spec.tunnel_ip.to_string());
        st.gateway_endpoint = Some(endpoint.to_string());
        st.routes = client.routes().iter().map(|n| n.to_string()).collect();
        st.handshake_age_seconds = age;
        st.tx_packets = client.tx_packets();
        st.rx_packets = client.rx_packets();
        st.error = None;
    };
    update_status(&client);

    let mut wg_tick = time::interval(Duration::from_millis(250));
    wg_tick.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
    let mut expiry_tick = time::interval(Duration::from_secs(1));
    expiry_tick.set_missed_tick_behavior(time::MissedTickBehavior::Skip);

    let mut udp_buf = [0u8; MAX_PACKET];
    let mut current_update = initial;

    loop {
        tokio::select! {
            biased;
            changed = stop_rx.changed() => {
                if changed.is_err() || *stop_rx.borrow() {
                    break;
                }
            }
            changed = scopes_rx.changed() => {
                if changed.is_err() {
                    break;
                }
                current_update = scopes_rx.borrow_and_update().clone();
                let desired = compute_routes(
                    &current_update.scopes,
                    current_update.current_time(),
                    endpoint.ip(),
                );
                routes.reconcile(&desired)?;
                client.set_routes(desired);
                update_status(&client);
                if client.routes().is_empty() {
                    break;
                }
            }
            _ = expiry_tick.tick() => {
                let desired = compute_routes(
                    &current_update.scopes,
                    current_update.current_time(),
                    endpoint.ip(),
                );
                if &desired != client.routes() {
                    routes.reconcile(&desired)?;
                    client.set_routes(desired);
                }
                update_status(&client);
                if client.routes().is_empty() {
                    break;
                }
            }
            _ = wg_tick.tick() => {
                if let Some(pkt) = client.tick_timers()? {
                    let _ = udp.send(&pkt).await;
                }
            }
            res = udp.recv(&mut udp_buf) => {
                let n = match res {
                    Ok(n) if n > 0 => n,
                    Ok(_) => continue,
                    Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::ConnectionRefused) => continue,
                    Err(e) => return Err(e.into()),
                };
                for action in client.handle_inbound(endpoint.ip(), &udp_buf[..n])? {
                    match action {
                        ClientAction::SendUdp(pkt) => {
                            let _ = udp.send(&pkt).await;
                        }
                        ClientAction::SendTun(pkt) => {
                            let _ = tun.send(&pkt);
                        }
                    }
                }
            }
            maybe_pkt = reader.packets.recv() => {
                let Some(pkt) = maybe_pkt else { break };
                if let Some(enc) = client.handle_outbound(&pkt)? {
                    let _ = udp.send(&enc).await;
                }
            }
        }
    }

    drop(routes);
    drop(reader);
    drop(tun);
    *shared.lock().unwrap() = TunnelStatus {
        state: "idle".into(),
        ..Default::default()
    };
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn stop_waits_for_cancellation_of_an_unresponsive_worker() {
        let (tx, mut rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let _held_until_exit = tx;
            std::future::pending::<()>().await;
        });
        join_worker(task, Duration::ZERO).await;
        assert_eq!(
            rx.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Closed)
        );
    }

    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    #[test]
    fn reader_cleanup_interrupts_reads_and_releases_full_channel() -> Result<()> {
        let interrupt = Arc::new(tun_rs::InterruptEvent::new()?);
        let (tx, packets) = tokio::sync::mpsc::channel(1);
        tx.try_send(vec![1])?;
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            let closed = tx.blocking_send(vec![2]).is_err();
            done_tx.send(closed).unwrap();
        });
        let reader = TunReader {
            interrupt: interrupt.clone(),
            packets,
            thread: Some(thread),
        };
        drop(reader);
        assert!(interrupt.is_trigger());
        assert!(done_rx.try_recv()?);
        Ok(())
    }

    #[test]
    fn compute_routes_filters_expired_non_public_and_excludes_gateway_host() {
        let scopes = vec![
            Scope {
                cidr: "203.0.113.0/24".into(),
                expires_at: 200,
            },
            Scope {
                cidr: "198.51.100.0/24".into(),
                expires_at: 50,
            },
            Scope {
                cidr: "10.0.0.0/8".into(),
                expires_at: 200,
            },
        ];
        let gw = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
        let routes = compute_routes(&scopes, 100, gw);
        assert!(!routes.is_empty());
        assert!(
            routes
                .iter()
                .all(|net| !net.contains(&Ipv4Addr::new(203, 0, 113, 10)))
        );
        assert!(
            routes
                .iter()
                .any(|net| net.contains(&Ipv4Addr::new(203, 0, 113, 11)))
        );
        assert!(
            routes
                .iter()
                .all(|net| !net.contains(&Ipv4Addr::new(198, 51, 100, 1)))
        );
        assert!(
            routes
                .iter()
                .all(|net| !net.contains(&Ipv4Addr::new(10, 0, 0, 1)))
        );
    }

    #[test]
    fn client_tunnel_filters_outbound_and_round_trips_wireguard_packets() -> Result<()> {
        let client_sk = StaticSecret::random_from_rng(OsRng);
        let client_pk = PublicKey::from(&client_sk);
        let gw_sk = StaticSecret::random_from_rng(OsRng);
        let gw_pk = PublicKey::from(&gw_sk);

        let tunnel_ip = tunnel_ipv4(1).unwrap();
        let allowed_dst = Ipv4Addr::new(198, 51, 100, 7);
        let denied_dst = Ipv4Addr::new(203, 0, 113, 9);

        let mut client = ClientTunnel::new(client_sk, gw_pk, tunnel_ip)?;
        client.set_routes(["198.51.100.0/24".parse().unwrap()].into_iter().collect());

        let mut gw = Tunn::new(gw_sk.clone(), client_pk, None, None, 1, None);
        let mut buf = [0u8; 2048];
        let gw_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

        // Complete WireGuard handshake
        let init = client.initiate()?.expect("handshake init");
        let TunnResult::WriteToNetwork(resp) = gw.decapsulate(None, &init, &mut buf) else {
            panic!("expected handshake response");
        };
        let actions = client.handle_inbound(gw_ip, resp)?;
        assert_eq!(actions.len(), 1);
        let ClientAction::SendUdp(confirm) = &actions[0] else {
            panic!("expected confirm keepalive");
        };
        assert!(matches!(
            gw.decapsulate(None, confirm, &mut buf),
            TunnResult::Done
        ));
        assert!(client.handshake_age_seconds().is_some());

        let make_pkt = |src: Ipv4Addr, dst: Ipv4Addr| {
            let mut pkt = vec![0u8; 28];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
            pkt[8] = 64;
            pkt[9] = 17;
            pkt[12..16].copy_from_slice(&src.octets());
            pkt[16..20].copy_from_slice(&dst.octets());
            pkt
        };

        // Out-of-scope or spoofed packets are dropped before WireGuard encapsulation.
        assert!(
            client
                .handle_outbound(&make_pkt(tunnel_ip, denied_dst))?
                .is_none()
        );
        assert!(
            client
                .handle_outbound(&make_pkt(tunnel_ipv4(8).unwrap(), allowed_dst))?
                .is_none()
        );

        // Allowed packet encrypts cleanly and decrypts on gateway.
        let allowed_pkt = make_pkt(tunnel_ip, allowed_dst);
        let enc = client
            .handle_outbound(&allowed_pkt)?
            .expect("allowed outbound packet");
        let TunnResult::WriteToTunnelV4(dec, _) = gw.decapsulate(None, &enc, &mut buf) else {
            panic!("expected decrypted packet at gateway");
        };
        assert_eq!(dec, allowed_pkt.as_slice());
        assert_eq!(client.tx_packets(), 1);

        // Return packet decrypts and is delivered to TUN only if dst == tunnel_ip.
        let reply = make_pkt(allowed_dst, tunnel_ip);
        let TunnResult::WriteToNetwork(enc_reply) = gw.encapsulate(&reply, &mut buf) else {
            panic!("expected encrypted reply");
        };
        assert_eq!(
            client.handle_inbound(gw_ip, enc_reply)?,
            vec![ClientAction::SendTun(reply)]
        );
        assert_eq!(client.rx_packets(), 1);

        // The exit restarts and drops the old session: after 2 s without a
        // reply the client handshakes again, at most once per 10 s.
        let mut gw = Tunn::new(gw_sk, client_pk, None, None, 2, None);
        client
            .handle_outbound(&allowed_pkt)?
            .expect("sent on the old session");
        let start = Instant::now();
        // One unanswered packet, such as a final ACK, never probes.
        assert!(client.tick_timers_at(start + STALL * 3)?.is_none());
        client
            .handle_outbound(&allowed_pkt)?
            .expect("retried on the old session");
        assert!(
            client
                .tick_timers_at(start + Duration::from_secs(1))?
                .is_none()
        );
        let init = client
            .tick_timers_at(start + STALL)?
            .expect("probe handshake");
        assert!(
            client
                .tick_timers_at(start + STALL + Duration::from_secs(1))?
                .is_none()
        );
        // Without new traffic an idle tunnel is not probed again.
        assert!(
            client
                .tick_timers_at(start + STALL + PROBE_INTERVAL * 2)?
                .is_none()
        );
        assert!(matches!(
            gw.decapsulate(None, &init, &mut buf),
            TunnResult::WriteToNetwork(_)
        ));
        Ok(())
    }
}
