//! Resident WireGuard gateway daemon (`outpost-gateway serve` & `public-key`).
//! Opens one TUN interface for the tunnel pool, enforces per-packet policy in
//! memory using policy snapshots, and relies on OS IPv4 forwarding/NAT.
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use boringtun::x25519::{PublicKey, StaticSecret};
use outpost_gateway::{
    policy::PolicySnapshot,
    router::{GatewayEngine, RouterAction},
};
use outpost_protocol::device::{GATEWAY_TUNNEL_IP, TUNNEL_MTU, TUNNEL_PREFIX};
use rand_core::OsRng;
use sqlx::{Connection, SqliteConnection, sqlite::SqliteConnectOptions};
use std::{
    fs,
    io::ErrorKind,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{net::UdpSocket, sync::mpsc, time};
use tun_rs::{DeviceBuilder, InterruptEvent};

const POLICY_REFRESH: Duration = Duration::from_secs(1);
const TIMER_TICK: Duration = Duration::from_millis(250);
#[cfg(target_os = "linux")]
const NAT_TABLE: &str = "outpost_gateway_nat";

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

// Package defaults. An administrator overrides them with OUTPOST_GATEWAY_* in
// /etc/outpost/gateway.env; the service never takes command-line options.
const DEFAULT_DB: &str = "/var/lib/outpost/outpost.sqlite3";
const DEFAULT_KEY: &str = "/etc/outpost/gateway.key";
const DEFAULT_LISTEN: &str = "0.0.0.0:51820";
const KEY_NAME: &str = "gateway.key";

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn key_path(var: &dyn Fn(&str) -> Option<String>) -> PathBuf {
    if let Some(path) = var("OUTPOST_GATEWAY_KEY") {
        return path.into();
    }
    // Under systemd the unit hands the key over with LoadCredential.
    match var("CREDENTIALS_DIRECTORY") {
        Some(dir) => Path::new(&dir).join(KEY_NAME),
        None => DEFAULT_KEY.into(),
    }
}

/// Load the private key, creating it (0600, in a 0700 directory) on first use.
fn ensure_key(path: &Path) -> Result<StaticSecret> {
    if !path.exists() {
        #[cfg(unix)]
        {
            use std::{
                io::Write,
                os::unix::fs::{DirBuilderExt, OpenOptionsExt},
            };
            if let Some(dir) = path.parent().filter(|d| !d.exists()) {
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(dir)
                    .with_context(|| format!("create {}", dir.display()))?;
            }
            let secret = StaticSecret::random_from_rng(OsRng);
            let mut file = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(path)
                .with_context(|| format!("create {}", path.display()))?;
            writeln!(file, "{}", STANDARD.encode(secret.to_bytes()))?;
        }
    }
    load_secret(path)
}

/// `outpost-gateway public-key`: print the exit's public key for the console's
/// settings, creating the private key on first use.
pub fn public_key(args: &[String]) -> Result<()> {
    ensure!(args.is_empty(), "usage: outpost-gateway public-key");
    let secret = ensure_key(&key_path(&var))?;
    println!("{}", STANDARD.encode(PublicKey::from(&secret).as_bytes()));
    Ok(())
}

/// The interface of the lowest-metric IPv4 default route in /proc/net/route.
fn default_route(table: &str) -> Option<String> {
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let flags = u16::from_str_radix(f.get(3)?, 16).ok()?;
            (f.get(1) == Some(&"00000000") && f.get(7) == Some(&"00000000") && flags & 1 == 1)
                .then(|| Some((f.get(6)?.parse::<u32>().ok()?, f[0].to_owned())))?
        })
        .min()
        .map(|(_, iface)| iface)
}

fn load_secret(path: &Path) -> Result<StaticSecret> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::symlink_metadata(path)
            .with_context(|| format!("inspect key file {}", path.display()))?;
        ensure!(
            meta.is_file() && meta.permissions().mode() & 0o077 == 0,
            "private key must be a regular file accessible only to its owner (0600)"
        );
    }
    let raw = fs::read_to_string(path)?;
    let bytes: [u8; 32] = STANDARD
        .decode(raw.trim())
        .context("decode base64 private key")?
        .try_into()
        .map_err(|_| anyhow::anyhow!("private key must decode to 32 bytes"))?;
    Ok(StaticSecret::from(bytes))
}

struct ServeArgs {
    db: PathBuf,
    key: PathBuf,
    listen: SocketAddr,
    tun_name: String,
    // Read only by the Linux NAT setup.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    nat_out: Option<String>,
}

fn settings(var: &dyn Fn(&str) -> Option<String>, routes: &str, linux: bool) -> Result<ServeArgs> {
    let listen = var("OUTPOST_GATEWAY_LISTEN").unwrap_or_else(|| DEFAULT_LISTEN.into());
    let nat_out = match var("OUTPOST_GATEWAY_NAT_OUT") {
        Some(_) if !linux => bail!("OUTPOST_GATEWAY_NAT_OUT is only supported on Linux"),
        Some(iface) => Some(iface),
        None if linux => Some(default_route(routes).context(
            "no IPv4 default route; set OUTPOST_GATEWAY_NAT_OUT to the egress interface",
        )?),
        None => None,
    };
    Ok(ServeArgs {
        db: var("OUTPOST_GATEWAY_DB")
            .unwrap_or_else(|| DEFAULT_DB.into())
            .into(),
        key: key_path(var),
        listen: listen
            .parse()
            .with_context(|| format!("invalid OUTPOST_GATEWAY_LISTEN {listen}"))?,
        tun_name: var("OUTPOST_GATEWAY_TUN")
            .unwrap_or_else(|| if linux { "outpost0" } else { "" }.into()),
        nat_out,
    })
}

#[cfg(target_os = "linux")]
fn run_nft(args: &[&str], input: Option<&str>) -> Result<()> {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    let mut child = Command::new("nft")
        .args(args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .context("cannot start nft")?;
    let written = if let Some(text) = input {
        child.stdin.take().unwrap().write_all(text.as_bytes())
    } else {
        Ok(())
    };
    let out = child.wait_with_output()?;
    if !out.status.success() {
        let detail = String::from_utf8_lossy(&out.stderr);
        bail!("nft failed ({}): {}", out.status, detail.trim());
    }
    written?;
    Ok(())
}

#[cfg(target_os = "linux")]
struct NatGuard {
    installed: bool,
}

#[cfg(target_os = "linux")]
impl NatGuard {
    fn setup(out_iface: Option<&str>) -> Result<Self> {
        let Some(iface) = out_iface else {
            return Ok(Self { installed: false });
        };
        ensure!(
            !iface.is_empty()
                && iface.len() <= 15
                && iface
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
            "invalid OUTPOST_GATEWAY_NAT_OUT interface name"
        );
        let subnet = outpost_protocol::device::TUNNEL_NETWORK;
        let rules = format!(
            "add table ip {NAT_TABLE}\n\
             flush table ip {NAT_TABLE}\n\
             add chain ip {NAT_TABLE} postrouting {{ type nat hook postrouting priority srcnat; policy accept; }}\n\
             add rule ip {NAT_TABLE} postrouting oifname \"{iface}\" ip saddr {subnet} masquerade\n"
        );
        run_nft(&["-f", "-"], Some(&rules))
            .context("install nftables masquerade rule for gateway tunnel subnet")?;
        Ok(Self { installed: true })
    }
}

#[cfg(target_os = "linux")]
impl Drop for NatGuard {
    fn drop(&mut self) {
        if self.installed {
            let _ = run_nft(&["delete", "table", "ip", NAT_TABLE], None);
        }
    }
}

enum PolicySource {
    Local(SqliteConnection),
    Socket(PathBuf),
}

impl PolicySource {
    async fn load(&mut self) -> Result<PolicySnapshot> {
        use outpost_audit::policy::{GatewayPolicy, MAX_POLICY_BYTES};
        use tokio::{io::AsyncReadExt, net::UnixStream};
        match self {
            Self::Local(db) => Ok(PolicySnapshot::load(db).await?),
            Self::Socket(path) => {
                // A missing, partial or stalled response cannot extend a grant.
                let data = time::timeout(POLICY_REFRESH, async {
                    let mut stream = UnixStream::connect(path).await?;
                    let len = stream.read_u32().await? as usize;
                    ensure!(len <= MAX_POLICY_BYTES, "policy exceeds frame limit");
                    let mut data = vec![0; len];
                    stream.read_exact(&mut data).await?;
                    Ok::<_, anyhow::Error>(data)
                })
                .await??;
                let policy: GatewayPolicy = serde_json::from_slice(&data)?;
                Ok(PolicySnapshot::from_policy(policy))
            }
        }
    }
}

fn apply_policy(engine: &mut GatewayEngine, update: Result<PolicySnapshot>) -> Result<()> {
    match update {
        Ok(snapshot) => engine.sync_policy(snapshot),
        Err(err) => {
            // A failed read may hide a revocation. Discard the sessions as well as the rules.
            engine.sync_policy(PolicySnapshot::default());
            return Err(err);
        }
    }
    Ok(())
}

// Bound the age of a snapshot even if the worker stalls outside async I/O.
const POLICY_MAX_AGE: Duration = Duration::from_secs(2);

struct PolicyUpdate {
    started: time::Instant,
    snapshot: Result<PolicySnapshot>,
}

fn policy_worker(mut source: PolicySource) -> Result<mpsc::Receiver<PolicyUpdate>> {
    // Keep failures ordered with successful loads: a watch channel could
    // coalesce a failure and recovery, leaving old WireGuard sessions alive.
    let (tx, rx) = mpsc::channel(1);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    thread::Builder::new()
        .name("gateway-policy".into())
        .spawn(move || {
            runtime.block_on(async move {
                let mut ticks =
                    time::interval_at(time::Instant::now() + POLICY_REFRESH, POLICY_REFRESH);
                ticks.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        _ = tx.closed() => break,
                        _ = ticks.tick() => (),
                    }
                    let started = time::Instant::now();
                    let snapshot = tokio::select! {
                        _ = tx.closed() => break,
                        result = time::timeout(POLICY_REFRESH, source.load()) =>
                            result.context("policy refresh timed out").and_then(|r| r),
                    };
                    if tx.send(PolicyUpdate { started, snapshot }).await.is_err() {
                        break;
                    }
                }
                if let PolicySource::Local(db) = source {
                    let _ = db.close().await;
                }
            });
        })?;
    Ok(rx)
}

enum Input {
    Udp(std::io::Result<(usize, SocketAddr)>),
    Tun(Option<Vec<u8>>),
}

// Poll the other direction first after a win. A quiet direction never blocks
// the busy one. Both receive futures are cancellation safe.
async fn next_packet(
    prefer_tun: &mut bool,
    udp: impl Future<Output = std::io::Result<(usize, SocketAddr)>>,
    tun: impl Future<Output = Option<Vec<u8>>>,
) -> Input {
    let packet = if *prefer_tun {
        tokio::select! {
            biased;
            value = tun => Input::Tun(value),
            value = udp => Input::Udp(value),
        }
    } else {
        tokio::select! {
            biased;
            value = udp => Input::Udp(value),
            value = tun => Input::Tun(value),
        }
    };
    *prefer_tun = matches!(packet, Input::Udp(_));
    packet
}

#[derive(Default)]
struct SendFailures {
    udp: u64,
    tun: u64,
}

impl SendFailures {
    fn send_udp(&mut self, udp: &UdpSocket, dst: SocketAddr, pkt: &[u8]) {
        if !matches!(udp.try_send_to(pkt, dst), Ok(n) if n == pkt.len()) {
            self.udp += 1;
        }
    }

    fn report(&mut self) {
        if self.udp != 0 || self.tun != 0 {
            eprintln!("gateway send drops: udp={}, tun={}", self.udp, self.tun);
            *self = Self::default();
        }
    }
}

#[tokio::main(flavor = "current_thread")]
pub async fn run(args: &[String]) -> Result<()> {
    ensure!(
        args.is_empty(),
        "usage: outpost-gateway serve (configure with OUTPOST_GATEWAY_DB, _KEY, _LISTEN, _TUN, _NAT_OUT)"
    );
    let linux = cfg!(target_os = "linux");
    let routes = if linux {
        fs::read_to_string("/proc/net/route").context("read /proc/net/route")?
    } else {
        String::new()
    };
    let cfg = settings(&var, &routes, linux)?;
    let secret = load_secret(&cfg.key)?;
    #[cfg(target_os = "linux")]
    ensure!(
        fs::read_to_string("/proc/sys/net/ipv4/ip_forward").is_ok_and(|s| s.trim() == "1"),
        "IPv4 forwarding is off; the installer enables it in /etc/sysctl.d/90-outpost-gateway.conf"
    );

    let (mut source, audit_path) = if let Some(dir) = var("OUTPOST_GATEWAY_SOCKET_DIR") {
        let dir = PathBuf::from(dir);
        ensure!(
            dir.is_absolute(),
            "gateway socket directory must be absolute"
        );
        (
            PolicySource::Socket(dir.join("outpost.policy.sock")),
            dir.join("outpost.audit.sock"),
        )
    } else {
        let options = SqliteConnectOptions::new()
            .filename(&cfg.db)
            .create_if_missing(false)
            .read_only(true)
            .busy_timeout(Duration::from_millis(500));
        let db = SqliteConnection::connect_with(&options)
            .await
            .with_context(|| format!("open SQLite database {}", cfg.db.display()))?;
        (PolicySource::Local(db), cfg.db.with_extension("audit.sock"))
    };
    let mut engine = GatewayEngine::new(secret);
    let initial = time::Instant::now();
    apply_policy(&mut engine, source.load().await)?;
    let mut updates = policy_worker(source)?;

    let mut builder = DeviceBuilder::new()
        .ipv4(GATEWAY_TUNNEL_IP, TUNNEL_PREFIX, None)
        .mtu(TUNNEL_MTU)
        .enable(true);
    if !cfg.tun_name.is_empty() {
        builder = builder.name(&cfg.tun_name);
    }
    let tun = Arc::new(builder.build_sync().context("create gateway TUN device")?);
    tun.set_nonblocking(true).context("set TUN nonblocking")?;
    let tun_name = tun.name().unwrap_or_else(|_| cfg.tun_name.clone());
    let interrupt = Arc::new(InterruptEvent::new()?);
    #[cfg(target_os = "linux")]
    let _nat = NatGuard::setup(cfg.nat_out.as_deref())?;

    let udp = UdpSocket::bind(cfg.listen)
        .await
        .with_context(|| format!("bind UDP {}", cfg.listen))?;

    println!(
        "outpost-gateway listening on {} (tun {}, {}/{}, public_key={}, peers={})",
        udp.local_addr()?,
        tun_name,
        GATEWAY_TUNNEL_IP,
        TUNNEL_PREFIX,
        STANDARD.encode(engine.public_key().as_bytes()),
        engine.peer_count(),
    );

    let (tun_tx, mut tun_rx) = mpsc::channel::<Vec<u8>>(256);
    let reader_tun = tun.clone();
    let reader_int = interrupt.clone();
    let reader = thread::spawn(move || {
        let mut buf = [0u8; 2048];
        loop {
            match reader_tun.recv_intr(&mut buf, &reader_int) {
                Ok(n) if n > 0 => {
                    if tun_tx.blocking_send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
                Ok(_) => break,
                Err(e) if e.kind() == ErrorKind::WouldBlock => continue,
                Err(_) => break,
            }
        }
    });

    let audit = crate::audit::Reporter::start(&audit_path);
    let mut audit_tick = time::interval(Duration::from_secs(5));
    audit_tick.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
    let mut limiter_tick = time::interval(Duration::from_secs(1));
    limiter_tick.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
    let expiry = time::sleep_until(initial + POLICY_MAX_AGE);
    tokio::pin!(expiry);
    let mut prefer_tun = false;
    let mut failures = SendFailures::default();
    let mut wg_tick = time::interval(TIMER_TICK);
    wg_tick.set_missed_tick_behavior(time::MissedTickBehavior::Skip);

    let mut udp_buf = [0u8; 2048];

    let shutdown = async {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let mut sigterm = signal(SignalKind::terminate()).ok();
            tokio::select! {
                _ = tokio::signal::ctrl_c() => (),
                _ = async {
                    if let Some(s) = &mut sigterm {
                        s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => (),
            }
        }
    };
    tokio::pin!(shutdown);

    let result = loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => break Ok(()),
            _ = &mut expiry => {
                engine.sync_policy(PolicySnapshot::default());
                eprintln!("policy worker stalled, all peers removed");
                expiry.as_mut().reset(time::Instant::now() + POLICY_MAX_AGE);
            }
            update = updates.recv() => {
                let Some(update) = update else {
                    break Err(anyhow::anyhow!("policy worker stopped"));
                };
                let deadline = update.started + POLICY_MAX_AGE;
                if deadline <= time::Instant::now() {
                    engine.sync_policy(PolicySnapshot::default());
                    continue;
                }
                expiry.as_mut().reset(deadline);
                if let Err(err) = apply_policy(&mut engine, update.snapshot) {
                    eprintln!("policy refresh failed, all peers removed: {err}");
                }
            }
            _ = limiter_tick.tick() => engine.reset_rate_limiter(),
            _ = audit_tick.tick() => {
                audit.flush(&mut engine.audit);
                failures.report();
            }
            _ = wg_tick.tick() => {
                for (dst, pkt) in engine.tick_timers() {
                    failures.send_udp(&udp, dst, &pkt);
                }
            }
            input = next_packet(&mut prefer_tun, udp.recv_from(&mut udp_buf), tun_rx.recv()) => {
                match input {
                    Input::Udp(Ok((n, src))) => {
                        for action in engine.handle_udp(src, &udp_buf[..n], now_unix()) {
                            match action {
                                RouterAction::SendUdp(dst, pkt) => failures.send_udp(&udp, dst, &pkt),
                                RouterAction::SendTun(pkt) => {
                                    if !matches!(tun.send(&pkt), Ok(n) if n == pkt.len()) {
                                        failures.tun += 1;
                                    }
                                }
                            }
                        }
                    }
                    Input::Udp(Err(_)) => continue,
                    Input::Tun(Some(pkt)) => {
                        if let Some((dst, enc)) = engine.handle_tun(&pkt, now_unix()) {
                            failures.send_udp(&udp, dst, &enc);
                        }
                    }
                    Input::Tun(None) => break Err(anyhow::anyhow!("TUN reader stopped")),
                }
            }
        }
    };

    drop(updates);
    let _ = interrupt.trigger();
    drop(tun_rx);
    let _ = reader.join();
    failures.report();
    audit.shutdown(&mut engine.audit).await;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUTES: &str =
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
wg0\t00000000\t00000000\t0001\t0\t0\t600\t00000000\t0\t0\t0
ens18\t00000000\t0111630A\t0003\t0\t0\t100\t00000000\t0\t0\t0
ens18\t0011630A\t00000000\t0001\t0\t0\t100\t80FFFFFF\t0\t0\t0
down0\t00000000\t00000000\t0000\t0\t0\t1\t00000000\t0\t0\t0
";

    #[test]
    fn package_defaults_need_no_configuration() -> Result<()> {
        let cfg = settings(&|_| None, ROUTES, true)?;
        assert_eq!(cfg.db, Path::new(DEFAULT_DB));
        assert_eq!(cfg.key, Path::new(DEFAULT_KEY));
        assert_eq!(cfg.listen, "0.0.0.0:51820".parse()?);
        assert_eq!(cfg.tun_name, "outpost0");
        assert_eq!(cfg.nat_out.as_deref(), Some("ens18"));
        assert!(settings(&|_| None, "Iface\n", true).is_err());
        assert_eq!(settings(&|_| None, "", false)?.nat_out, None);
        Ok(())
    }

    #[test]
    fn environment_overrides_defaults() -> Result<()> {
        let env = |name: &str| {
            let value = match name {
                "CREDENTIALS_DIRECTORY" => "/run/credentials/outpost-gateway.service",
                "OUTPOST_GATEWAY_DB" => "/srv/outpost.sqlite3",
                "OUTPOST_GATEWAY_LISTEN" => "100.120.87.76:51821",
                "OUTPOST_GATEWAY_NAT_OUT" => "eth1",
                _ => return None,
            };
            Some(value.to_owned())
        };
        let cfg = settings(&env, "", true)?;
        assert_eq!(
            cfg.key,
            Path::new("/run/credentials/outpost-gateway.service/gateway.key")
        );
        assert_eq!(cfg.db, Path::new("/srv/outpost.sqlite3"));
        assert_eq!(cfg.listen, "100.120.87.76:51821".parse()?);
        assert_eq!(cfg.nat_out.as_deref(), Some("eth1"));
        assert!(settings(&env, "", false).is_err());
        let bad = |name: &str| (name == "OUTPOST_GATEWAY_LISTEN").then(|| "nope".to_owned());
        assert!(settings(&bad, ROUTES, true).is_err());
        Ok(())
    }

    #[test]
    fn key_is_created_once_and_kept() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("etc/outpost").join(KEY_NAME);
        let first = ensure_key(&path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
            assert_eq!(
                fs::metadata(path.parent().unwrap())?.permissions().mode() & 0o777,
                0o700
            );
        }
        assert_eq!(ensure_key(&path)?.to_bytes(), first.to_bytes());
        Ok(())
    }

    #[tokio::test]
    async fn both_directions_progress_when_busy_and_when_one_is_idle() -> Result<()> {
        use std::future::{pending, ready};
        let addr: SocketAddr = "127.0.0.1:51820".parse()?;
        let mut prefer_tun = false;
        for i in 0..1024 {
            let packet =
                next_packet(&mut prefer_tun, ready(Ok((1, addr))), ready(Some(vec![1]))).await;
            assert_eq!(matches!(packet, Input::Tun(_)), i % 2 == 1);
        }
        time::timeout(Duration::from_secs(1), async {
            for _ in 0..2 {
                assert!(matches!(
                    next_packet(&mut prefer_tun, ready(Ok((1, addr))), pending()).await,
                    Input::Udp(_)
                ));
            }
            for _ in 0..2 {
                assert!(matches!(
                    next_packet(&mut prefer_tun, pending(), ready(Some(vec![1]))).await,
                    Input::Tun(_)
                ));
            }
        })
        .await?;
        Ok(())
    }

    #[tokio::test]
    async fn stalled_policy_io_does_not_hold_up_packets_and_reports_failure() -> Result<()> {
        use tokio::net::UnixListener;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("policy.sock");
        let listener = UnixListener::bind(&path)?;
        let mut updates = policy_worker(PolicySource::Socket(path))?;
        let (_stalled, _) = time::timeout(Duration::from_secs(4), listener.accept()).await??;
        let mut prefer_tun = false;
        let packet = tokio::select! {
            biased;
            _ = updates.recv() => panic!("unexpected policy response"),
            packet = next_packet(&mut prefer_tun, std::future::pending(), std::future::ready(Some(vec![1]))) => packet,
        };
        assert!(matches!(packet, Input::Tun(Some(_))));
        let update = time::timeout(Duration::from_secs(4), updates.recv())
            .await?
            .unwrap();
        assert!(update.snapshot.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn socket_policy_and_truncated_refresh() -> Result<()> {
        use tokio::{io::AsyncWriteExt, net::UnixListener};
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("policy.sock");
        let listener = UnixListener::bind(&path)?;
        let response = serde_json::to_vec(&serde_json::json!({
            "device_rows":[{"id":1,"user_id":1,"public_key":vec![9;32]}],
            "target_rows":[],"audit_window":1200
        }))?;
        let serve = tokio::spawn(async move {
            for frame in [&response[..], &response[..2]] {
                let (mut stream, _) = listener.accept().await?;
                stream.write_u32(response.len() as u32).await?;
                stream.write_all(frame).await?;
            }
            Ok::<_, std::io::Error>(())
        });
        let mut engine = GatewayEngine::new(StaticSecret::random_from_rng(OsRng));
        let mut source = PolicySource::Socket(path);
        apply_policy(&mut engine, source.load().await)?;
        assert_eq!(engine.peer_count(), 1);
        assert!(apply_policy(&mut engine, source.load().await).is_err());
        assert_eq!(engine.peer_count(), 0);
        serve.await??;
        Ok(())
    }

    #[tokio::test]
    async fn failed_refresh_evicts_peers_and_recovery_respects_disablement() -> Result<()> {
        let mut db = SqliteConnection::connect("sqlite::memory:").await?;
        sqlx::migrate!("../outpost-server/migrations")
            .run(&mut db)
            .await?;
        sqlx::raw_sql(
            "INSERT INTO users(id,issuer,subject) VALUES (1,'test','one'),(2,'test','two');
             INSERT INTO devices(id,user_id,public_key,registered_at)
             VALUES (1,1,randomblob(32),0),(2,2,randomblob(32),0);",
        )
        .execute(&mut db)
        .await?;
        let mut engine = GatewayEngine::new(StaticSecret::random_from_rng(OsRng));
        let mut source = PolicySource::Local(db);
        apply_policy(&mut engine, source.load().await)?;
        assert_eq!(engine.peer_count(), 2);

        let PolicySource::Local(db) = &mut source else {
            unreachable!()
        };
        // Break the second query, after reading the active devices.
        sqlx::query("ALTER TABLE application_targets RENAME TO unavailable")
            .execute(db)
            .await?;
        assert!(apply_policy(&mut engine, source.load().await).is_err());
        assert_eq!(engine.peer_count(), 0);

        let PolicySource::Local(db) = &mut source else {
            unreachable!()
        };
        sqlx::raw_sql(
            "UPDATE users SET disabled_at=unixepoch() WHERE id=1;
             ALTER TABLE unavailable RENAME TO application_targets;",
        )
        .execute(db)
        .await?;
        apply_policy(&mut engine, source.load().await)?;
        assert_eq!(engine.peer_count(), 1);
        Ok(())
    }
}
