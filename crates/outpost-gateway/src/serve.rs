//! Resident WireGuard gateway daemon (`outpost-gateway serve` & `keygen`).
//! Opens one TUN interface for the tunnel pool, enforces per-packet policy in
//! memory using read-only SQLite snapshots, and relies on OS IPv4 forwarding/NAT.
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

pub fn keygen(args: &[String]) -> Result<()> {
    let path = match args {
        [p] => PathBuf::from(p),
        _ => bail!("usage: outpost-gateway keygen <PRIVATE_KEY_FILE>"),
    };
    ensure!(!path.exists(), "key file already exists: {}", path.display());
    let secret = StaticSecret::random_from_rng(OsRng);
    let public = PublicKey::from(&secret);
    let encoded_secret = STANDARD.encode(secret.to_bytes());
    let encoded_public = STANDARD.encode(public.as_bytes());
    #[cfg(unix)]
    {
        use std::{io::Write, os::unix::fs::OpenOptionsExt};
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&path)
            .with_context(|| format!("create {}", path.display()))?;
        writeln!(file, "{encoded_secret}")?;
    }
    println!("{encoded_public}");
    Ok(())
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
    nat_out: Option<String>,
}

fn parse_serve_args(args: &[String]) -> Result<ServeArgs> {
    let mut db = None;
    let mut key = None;
    let mut listen: SocketAddr = "0.0.0.0:51820".parse()?;
    let mut tun_name = if cfg!(target_os = "macos") {
        String::new()
    } else {
        "outpost0".to_owned()
    };
    let mut nat_out = None;

    let mut iter = args.iter();
    while let Some(flag) = iter.next() {
        let val = iter
            .next()
            .with_context(|| format!("missing value for {flag}"))?;
        match flag.as_str() {
            "--db" => db = Some(PathBuf::from(val)),
            "--key" => key = Some(PathBuf::from(val)),
            "--listen" => listen = val.parse().context("invalid --listen IP:port")?,
            "--tun" => tun_name = val.clone(),
            "--nat-out" => nat_out = Some(val.clone()),
            _ => bail!(
                "usage: outpost-gateway serve --db <SQLITE_PATH> --key <PRIVATE_KEY_FILE> [--listen 0.0.0.0:51820] [--tun outpost0] [--nat-out <IFACE>]"
            ),
        }
    }
    Ok(ServeArgs {
        db: db.context("missing --db <SQLITE_PATH>")?,
        key: key.context("missing --key <PRIVATE_KEY_FILE>")?,
        listen,
        tun_name,
        nat_out,
    })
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
            "invalid --nat-out interface name"
        );
        let subnet = format!("{GATEWAY_TUNNEL_IP}/{TUNNEL_PREFIX}");
        let rules = format!(
            "add table ip {NAT_TABLE}\n\
             flush table ip {NAT_TABLE}\n\
             add chain ip {NAT_TABLE} postrouting {{ type nat hook postrouting priority srcnat; policy accept; }}\n\
             add rule ip {NAT_TABLE} postrouting oifname \"{iface}\" ip saddr {subnet} masquerade\n"
        );
        crate::lab::exec("nft", &["-f", "-"], Some(&rules))
            .context("install nftables masquerade rule for gateway tunnel subnet")?;
        Ok(Self { installed: true })
    }
}

#[cfg(target_os = "linux")]
impl Drop for NatGuard {
    fn drop(&mut self) {
        if self.installed {
            let _ = crate::lab::exec("nft", &["delete", "table", "ip", NAT_TABLE], None);
        }
    }
}

async fn refresh_policy(engine: &mut GatewayEngine, db: &mut SqliteConnection) -> Result<()> {
    match PolicySnapshot::load(db).await {
        Ok(snapshot) => engine.sync_policy(snapshot),
        Err(err) => {
            // A failed read may hide a revocation. Discard the sessions as well as the rules.
            engine.sync_policy(PolicySnapshot::default());
            return Err(err.into());
        }
    }
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
pub async fn run(args: &[String]) -> Result<()> {
    let cfg = parse_serve_args(args)?;
    let secret = load_secret(&cfg.key)?;

    #[cfg(target_os = "linux")]
    {
        if fs::read_to_string("/proc/sys/net/ipv4/ip_forward")
            .map(|s| s.trim() == "1")
            .unwrap_or(false)
            == false
        {
            eprintln!(
                "warning: /proc/sys/net/ipv4/ip_forward is not 1; forwarded traffic will not leave the host"
            );
        }
    }

    let options = SqliteConnectOptions::new()
        .filename(&cfg.db)
        .create_if_missing(false)
        .read_only(true)
        .busy_timeout(Duration::from_millis(500));
    let mut db = SqliteConnection::connect_with(&options)
        .await
        .with_context(|| format!("open SQLite database {}", cfg.db.display()))?;

    let mut engine = GatewayEngine::new(secret);
    refresh_policy(&mut engine, &mut db).await?;

    let mut builder = DeviceBuilder::new()
        .ipv4(GATEWAY_TUNNEL_IP, TUNNEL_PREFIX, None)
        .mtu(TUNNEL_MTU)
        .enable(true);
    if !cfg.tun_name.is_empty() {
        builder = builder.name(&cfg.tun_name);
    }
    let tun = Arc::new(builder.build_sync().context("create gateway TUN device")?);
    let tun_name = tun.name().unwrap_or_else(|_| cfg.tun_name.clone());
    let interrupt = Arc::new(InterruptEvent::new()?);
    #[cfg(target_os = "linux")]
    let _nat = NatGuard::setup(cfg.nat_out.as_deref())?;
    #[cfg(not(target_os = "linux"))]
    if cfg.nat_out.is_some() {
        bail!("--nat-out is only supported on Linux");
    }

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
                Err(e) if e.kind() == ErrorKind::Interrupted => break,
                Err(_) => break,
            }
        }
    });

    let mut policy_tick = time::interval(POLICY_REFRESH);
    policy_tick.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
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

    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => break,
            _ = policy_tick.tick() => {
                engine.reset_rate_limiter();
                if let Err(err) = refresh_policy(&mut engine, &mut db).await {
                    eprintln!("policy refresh failed, all peers removed: {err}");
                }
            }
            _ = wg_tick.tick() => {
                for (dst, pkt) in engine.tick_timers() {
                    let _ = udp.send_to(&pkt, dst).await;
                }
            }
            res = udp.recv_from(&mut udp_buf) => {
                let Ok((n, src)) = res else { continue };
                let now = now_unix();
                for action in engine.handle_udp(src, &udp_buf[..n], now) {
                    match action {
                        RouterAction::SendUdp(dst, pkt) => {
                            let _ = udp.send_to(&pkt, dst).await;
                        }
                        RouterAction::SendTun(pkt) => {
                            let _ = tun.send(&pkt);
                        }
                    }
                }
            }
            maybe_pkt = tun_rx.recv() => {
                let Some(pkt) = maybe_pkt else { break };
                let now = now_unix();
                if let Some((dst, enc)) = engine.handle_tun(&pkt, now) {
                    let _ = udp.send_to(&enc, dst).await;
                }
            }
        }
    }

    let _ = interrupt.trigger();
    drop(tun_rx);
    let _ = reader.join();
    let _ = db.close().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
        refresh_policy(&mut engine, &mut db).await?;
        assert_eq!(engine.peer_count(), 2);

        // Break the second query, after reading the active devices.
        sqlx::query("ALTER TABLE application_targets RENAME TO unavailable")
            .execute(&mut db)
            .await?;
        assert!(refresh_policy(&mut engine, &mut db).await.is_err());
        assert_eq!(engine.peer_count(), 0);

        sqlx::raw_sql(
            "UPDATE users SET disabled_at=unixepoch() WHERE id=1;
             ALTER TABLE unavailable RENAME TO application_targets;",
        )
        .execute(&mut db)
        .await?;
        refresh_policy(&mut engine, &mut db).await?;
        assert_eq!(engine.peer_count(), 1);
        Ok(())
    }
}
