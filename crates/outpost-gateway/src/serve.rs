//! Resident WireGuard gateway daemon (`outpost-gateway serve` & `public-key`).
//! Opens one TUN interface for the tunnel pool, enforces per-packet policy in
//! memory using policy snapshots, and relies on OS IPv4 forwarding/NAT.
mod forward;
mod policy_stream;
mod sockets;

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use boringtun::x25519::{PublicKey, StaticSecret};
use outpost_gateway::router::{GatewayEngine, LANES, Route, RouterAction};
use outpost_protocol::device::{GATEWAY_TUNNEL_IP, TUNNEL_MTU, TUNNEL_PREFIX};
use policy_stream::{PolicySource, policy_worker};
use rand_core::OsRng;
use sqlx::{Connection, SqliteConnection, sqlite::SqliteConnectOptions};
use std::{
    collections::HashMap,
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    net::UdpSocket,
    sync::{broadcast, oneshot},
    task::JoinSet,
    time,
};
use tun_rs::{DeviceBuilder, InterruptEvent};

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
    let credentials = std::env::var_os("CREDENTIALS_DIRECTORY").map(PathBuf::from);
    load_secret_from(path, credentials.as_deref())
}

fn load_secret_from(path: &Path, credentials: Option<&Path>) -> Result<StaticSecret> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::symlink_metadata(path)
            .with_context(|| format!("inspect key file {}", path.display()))?;
        // systemd keeps credentials private to the unit, but hands them over
        // as 0440 or 0400 owned by root. Other key files must be 0600.
        let managed = credentials.is_some_and(|dir| path.parent() == Some(dir));
        ensure!(
            meta.is_file() && (managed || meta.permissions().mode() & 0o077 == 0),
            "private key must be a regular file accessible only to its owner (0600)"
        );
    }
    #[cfg(not(unix))]
    let _ = credentials;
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
    workers: usize,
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
    let workers = match var("OUTPOST_GATEWAY_WORKERS") {
        Some(value) => value.parse().context("invalid OUTPOST_GATEWAY_WORKERS")?,
        None => thread::available_parallelism()
            .map_or(1, usize::from)
            .min(16),
    };
    ensure!(
        (1..=LANES).contains(&workers),
        "OUTPOST_GATEWAY_WORKERS must be 1..={LANES}"
    );
    Ok(ServeArgs {
        workers,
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

fn device_routes(update: &forward::Update) -> HashMap<[u8; 32], usize> {
    update
        .snapshot
        .devices()
        .filter_map(|d| Some((d.public_key, update.lanes.get(d.device_id)?)))
        .collect()
}

#[tokio::main(flavor = "current_thread")]
pub async fn run(args: &[String]) -> Result<()> {
    ensure!(
        args.is_empty(),
        "usage: outpost-gateway serve (configure with OUTPOST_GATEWAY_DB, _KEY, _LISTEN, _TUN, _NAT_OUT, _WORKERS)"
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

    let (source, audit_path) = if let Some(dir) = var("OUTPOST_GATEWAY_SOCKET_DIR") {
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
    let ingress = GatewayEngine::new(secret.clone());
    let initial = forward::Update::new(Arc::default(), None, cfg.workers, None);
    let mut by_key = device_routes(&initial);
    let (routes_tx, routes_rx) = tokio::sync::watch::channel(initial.lanes.clone());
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

    let sockets = sockets::open(cfg.listen)?;
    let udp = UdpSocket::from_std(sockets.control.try_clone()?)?;
    let mut tasks = JoinSet::new();
    // Ordered fanout. A worker that falls behind discards its sessions.
    let (policies, _) = broadcast::channel::<forward::Update>(2);
    let mut queues = Vec::with_capacity(LANES);
    let mut workers = Vec::new();
    for id in 0..cfg.workers {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let sender = sockets.lanes[id]
            .as_ref()
            .unwrap_or(&sockets.control)
            .try_clone()?;
        workers.push((
            runtime,
            forward::Worker {
                id,
                count: cfg.workers,
                engine: GatewayEngine::new(secret.clone()),
                lanes: Vec::new(),
                tun: tun.clone(),
                udp: sender,
                audit: crate::audit::Reporter::start(&audit_path),
                failures: forward::Failures::default(),
            },
        ));
    }
    for (i, socket) in sockets.lanes.into_iter().enumerate() {
        let (runtime, worker) = &mut workers[i % cfg.workers];
        let _entered = runtime.enter();
        let (tx, lane) = forward::channel(socket)?;
        queues.push(tx);
        worker.lanes.push(lane);
    }
    for (runtime, worker) in workers {
        let rx = policies.subscribe();
        tasks.spawn_blocking(move || runtime.block_on(worker.run(rx)));
    }
    let _ = policies.send(initial);
    let tun_drops = Arc::new(AtomicU64::new(0));
    let reader_drops = tun_drops.clone();
    let reader_int = interrupt.clone();
    let reader_queues = queues.clone();
    tasks.spawn_blocking(move || {
        forward::read_tun(tun, reader_int, reader_queues, reader_drops, routes_rx)
    });

    println!(
        "outpost-gateway listening on {} (tun {}, {}/{}, public_key={}, peers={}, workers={}, lanes={})",
        udp.local_addr()?,
        tun_name,
        GATEWAY_TUNNEL_IP,
        TUNNEL_PREFIX,
        STANDARD.encode(ingress.public_key().as_bytes()),
        by_key.len(),
        cfg.workers,
        LANES,
    );
    let mut limiter_tick = time::interval(Duration::from_secs(1));
    limiter_tick.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
    let mut report = time::interval(Duration::from_secs(5));
    let mut failures = forward::Failures::default();
    let mut udp_drops = 0u64;
    let mut udp_buf = [0u8; 2048];
    // Handshakes wait in the socket buffer until every worker has the first
    // policy, or an unknown device would be dropped and wait 5 s to retry.
    let mut admitting = false;
    let mut first: Option<(oneshot::Receiver<()>, oneshot::Sender<()>)> = None;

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
            stopped = tasks.join_next() => {
                break match stopped {
                    Some(Ok(Err(e))) => Err(e),
                    Some(Err(e)) => Err(e.into()),
                    _ => Err(anyhow::anyhow!("gateway forwarding thread stopped")),
                };
            }
            update = updates.recv() => {
                let Some(update) = update else {
                    break Err(anyhow::anyhow!("policy worker stopped"));
                };
                let (snapshot, mut ack) = update.into_parts();
                if !admitting {
                    let (installed, done) = oneshot::channel();
                    first = Some((done, std::mem::replace(&mut ack, installed)));
                }
                let next = forward::Update::new(snapshot, Some(&routes_tx.borrow()), cfg.workers, Some(ack));
                by_key = device_routes(&next);
                routes_tx.send_replace(next.lanes.clone());
                let _ = policies.send(next);
            }
            _ = async { (&mut first.as_mut().unwrap().0).await }, if first.is_some() => {
                let _ = first.take().unwrap().1.send(());
                admitting = true;
            }
            _ = limiter_tick.tick() => ingress.reset_rate_limiter(),
            _ = report.tick() => {
                let tun = tun_drops.swap(0, Ordering::Relaxed);
                if tun != 0 || udp_drops != 0 {
                    eprintln!("gateway queue drops: udp={udp_drops}, tun={tun}");
                    udp_drops = 0;
                }
                failures.report("control");
            }
            packet = udp.recv_from(&mut udp_buf), if admitting => {
                let Ok((n, src)) = packet else { continue; };
                match ingress.dispatch(src, &udp_buf[..n]) {
                    Ok(packet) => {
                        let lane = match packet.route() {
                            Route::Initiator(key) => {
                                let Some(&lane) = by_key.get(&key) else {continue};
                                lane
                            }
                            Route::Receiver(idx) => idx as usize % LANES,
                        };
                        if queues[lane].try_send(forward::Packet::Udp(packet)).is_err() {
                            udp_drops += 1;
                        }
                    }
                    Err(Some(RouterAction::SendUdp(dst, pkt))) => failures.udp(&sockets.control, dst, &pkt),
                    _ => (),
                }
            }
        }
    };
    drop(updates);
    drop(policies);
    let _ = interrupt.trigger();
    while let Some(joined) = tasks.join_next().await {
        joined??;
    }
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

    #[cfg(unix)]
    #[test]
    fn systemd_credentials_may_be_group_readable() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join(KEY_NAME);
        let secret = StaticSecret::random_from_rng(OsRng);
        fs::write(&path, STANDARD.encode(secret.to_bytes()))?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o440))?;
        assert!(load_secret_from(&path, None).is_err());
        assert_eq!(
            load_secret_from(&path, Some(dir.path()))?.to_bytes(),
            secret.to_bytes()
        );
        let other = tempfile::tempdir()?;
        assert!(load_secret_from(&path, Some(other.path())).is_err());
        Ok(())
    }

    #[test]
    fn rejects_invalid_worker_counts() {
        for count in ["0", "65", "abc"] {
            assert!(
                settings(
                    &|name| (name == "OUTPOST_GATEWAY_WORKERS").then(|| count.to_owned()),
                    ROUTES,
                    true
                )
                .is_err()
            );
        }
    }
}
