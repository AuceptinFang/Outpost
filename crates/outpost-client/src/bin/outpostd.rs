//! Device registration, policy sync, and system-service WireGuard tunnel.
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use boringtun::x25519::{PublicKey, StaticSecret};
use interprocess::local_socket::tokio::{Stream, prelude::*};
use outpost_client::{
    Command, Status, directory, ipc, save,
    service::{Operator, Service, origin},
    tunnel::TunnelManager,
};
use outpost_protocol::device::{DeviceConfig, POLICY_VERSION, Pairing, Registration, Scope};
use rand_core::OsRng;
use reqwest::{Client, Response, StatusCode, header::HeaderValue};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    env, fs,
    io::ErrorKind,
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
#[path = "outpostd/watch.rs"]
mod watch;
use watch::{Events, NextSync, WatchResult};

#[cfg(windows)]
#[path = "outpostd/windows.rs"]
mod windows;

const STATE: &str = "device.json";
fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}
async fn decode<T: DeserializeOwned>(mut response: Response, max: usize) -> Result<T> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(chunk.len() <= max - body.len(), "服务端响应过大");
        body.extend_from_slice(&chunk);
    }
    Ok(serde_json::from_slice(&body)?)
}

#[derive(Serialize, Deserialize)]
struct Device {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    operator: Option<Operator>,
    server: String,
    name: String,
    secret: [u8; 32],
    token: String,
    pairing: Option<(String, i64)>,
    paused: bool,
}
impl Device {
    fn public_key(&self) -> String {
        STANDARD.encode(PublicKey::from(&StaticSecret::from(self.secret)).as_bytes())
    }
    async fn request(&self, http: &Client, action: &str) -> Result<Response> {
        Ok(http
            .post(format!("{}/api/v1/client/{action}", self.server))
            .bearer_auth(&self.token)
            .timeout(Duration::from_secs(8))
            .send()
            .await?)
    }
}

/// The console being updated or unreachable is not a revocation. The exit
/// checks every packet and synced reports expire on their own, so the tunnel
/// keeps running until the console answers again.
const CONSOLE_UNAVAILABLE: &str = "控制台暂时不可用";

struct Daemon {
    service: Option<Service>,
    dir: PathBuf,
    http: Client,
    device: Option<Device>,
    config: Option<DeviceConfig>,
    next: NextSync,
    tunnel: TunnelManager,
    last_sync: Option<i64>,
    error: Option<String>,
    revoked: bool,
}
impl Daemon {
    fn open(dir: PathBuf, service: Option<Service>) -> Result<Self> {
        let device = match fs::read(dir.join(STATE)) {
            Ok(bytes) => {
                let d: Device = serde_json::from_slice(&bytes).context("设备文件损坏")?;
                ensure!(d.server == origin(&d.server)?, "服务地址无效");
                ensure!(
                    d.operator.as_ref() == service.as_ref().and_then(|s| s.operator.as_ref()),
                    "已保存设备属于其他操作账号，请先用原账号退出设备"
                );
                Some(d)
            }
            Err(e) if e.kind() == ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        let http = Client::builder()
            .connect_timeout(Duration::from_secs(8))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        let tunnel = TunnelManager::new(service.is_some());
        Ok(Self {
            service,
            dir,
            http,
            device,
            config: None,
            next: NextSync::after(0),
            tunnel,
            last_sync: None,
            error: None,
            revoked: false,
        })
    }
    async fn reconcile_tunnel(&mut self) {
        let secret = self.device.as_ref().filter(|d| !d.paused).map(|d| d.secret);
        self.tunnel.apply(self.config.as_ref(), secret).await;
    }
    async fn register(
        &mut self,
        server: Option<String>,
        name: Option<String>,
        grant: Option<String>,
        verifier: Option<String>,
    ) -> Result<()> {
        let server = origin(
            server
                .as_deref()
                .context("首次登录请提供 --server <服务地址>")?,
        )?;
        let name = name.unwrap_or_else(|| format!("{}-{}", env::consts::OS, env::consts::ARCH));
        ensure!(
            !name.trim().is_empty()
                && name.chars().count() <= 64
                && !name.chars().any(char::is_control),
            "设备名应包含 1 至 64 个字符"
        );
        let mut device = Device {
            operator: self
                .service
                .as_ref()
                .and_then(|s| s.operator.as_ref())
                .cloned(),
            server,
            name,
            secret: StaticSecret::random_from_rng(OsRng).to_bytes(),
            token: String::new(),
            pairing: None,
            paused: false,
        };
        let response = self
            .http
            .post(format!("{}/api/v1/client/register", device.server))
            .timeout(Duration::from_secs(8))
            .json(&Registration {
                name: device.name.clone(),
                platform: env::consts::OS.into(),
                public_key: device.public_key(),
                grant,
                verifier,
            })
            .send()
            .await?;
        match response.status() {
            StatusCode::OK => (),
            StatusCode::UNAUTHORIZED => bail!("登录授权已失效，请重新执行 up"),
            StatusCode::FORBIDDEN => bail!("管理员已关闭设备注册"),
            StatusCode::NOT_FOUND => bail!("服务端未开启 OIDC 设备注册"),
            StatusCode::INSUFFICIENT_STORAGE => bail!("隧道地址池已满，请联系管理员"),
            status => bail!("注册失败，HTTP {status}"),
        }
        let p: Pairing = decode(response, 4096).await?;
        ensure!(p.token.len() == 43, "服务端配对响应无效");
        device.token = p.token;
        if p.approved {
            device.pairing = None;
            save(&self.dir, STATE, &device)?;
            self.device = Some(device);
            self.revoked = false;
            self.error = None;
            self.refresh(None).await?;
            return Ok(());
        }
        ensure!(
            p.code.len() == 12 && p.code.bytes().all(|c| c.is_ascii_hexdigit()),
            "服务端配对响应无效"
        );
        device.pairing = Some((p.code, p.expires_at));
        save(&self.dir, STATE, &device)?;
        self.device = Some(device);
        self.next = NextSync::after(2);
        self.revoked = false;
        self.error = None;
        Ok(())
    }
    async fn clear(&mut self, revoked: bool) -> Result<()> {
        self.next = NextSync::after(0);
        self.config = None;
        self.error = None;
        self.last_sync = None;
        self.tunnel.stop().await;
        if self.device.is_some() {
            fs::remove_file(self.dir.join(STATE))?
        }
        self.device = None;
        self.revoked = revoked;
        Ok(())
    }
    async fn sync(&mut self, events: Option<Box<Events>>) -> Result<()> {
        let device = self.device.as_mut().context("请先登录")?;
        ensure!(!device.paused, "设备已暂停，请先执行 up");
        let response = device.request(&self.http, "sync").await?;
        match response.status() {
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => return self.clear(true).await,
            StatusCode::ACCEPTED if device.pairing.is_some() => {
                self.next = NextSync::after(2);
                self.error = None;
                self.tunnel.stop().await;
            }
            StatusCode::OK => {
                let version = response
                    .headers()
                    .get(POLICY_VERSION)
                    .cloned()
                    .context("缺少策略版本")?;
                let mut cfg: DeviceConfig = decode(response, 2 * 1024 * 1024).await?;
                // Older servers can still send IPv6 scopes.
                cfg.scopes.retain(Scope::is_ipv4);
                if device.pairing.is_some() {
                    device.pairing = None;
                    save(&self.dir, STATE, device)?;
                }
                self.next = NextSync::watch(device, &self.http, version, events);
                self.last_sync = Some(now());
                self.config = Some(cfg);
                self.error = None;
                self.reconcile_tunnel().await;
            }
            status => bail!("同步失败，HTTP {status}"),
        }
        Ok(())
    }
    async fn on_trigger(&mut self, result: WatchResult) {
        let Some(device) = self.device.as_ref() else {
            return;
        };
        match result {
            WatchResult::Sync(events) => {
                let _ = self.refresh(events).await;
            }
            WatchResult::Disconnected => {
                // An invalid version makes the first successful reconnect
                // request a snapshot, even if policy hasn't changed.
                self.next =
                    NextSync::watch(device, &self.http, HeaderValue::from_static("stale"), None);
                self.error = Some(CONSOLE_UNAVAILABLE.into());
            }
            WatchResult::Unchanged(version, events) => {
                self.next = NextSync::watch(device, &self.http, version, Some(events));
                // Retry failed setup locally without extending scope lifetimes.
                if self.tunnel.status().state == "error"
                    && let Some(mut cfg) = self.config.clone()
                {
                    cfg.server_time += (now() - self.last_sync.unwrap_or_default()).max(0);
                    self.tunnel.apply(Some(&cfg), Some(device.secret)).await;
                }
            }
        }
    }
    async fn refresh(&mut self, events: Option<Box<Events>>) -> Result<()> {
        if let Err(e) = self.sync(events).await {
            // Only a definite answer (401/403, handled in sync) removes access.
            self.error = Some(CONSOLE_UNAVAILABLE.into());
            self.next = NextSync::after(5);
            return Err(e);
        }
        Ok(())
    }
    fn active(&self) -> bool {
        self.device.as_ref().is_some_and(|d| !d.paused)
    }
    async fn paused(&mut self, value: bool) -> Result<()> {
        self.next = NextSync::after(0);
        if let Some(d) = self.device.as_mut() {
            d.paused = value;
            save(&self.dir, STATE, d)?;
        }
        self.config = None;
        self.error = None;
        self.tunnel.stop().await;
        Ok(())
    }
    async fn command(&mut self, cmd: Command) -> Result<Status> {
        match cmd {
            Command::Up {
                server,
                name,
                grant,
                verifier,
            } => {
                if let Some(d) = &self.device {
                    if let Some(s) = server {
                        ensure!(origin(&s)? == d.server, "更换服务端前请先 logout")
                    }
                    ensure!(name.is_none_or(|n| n == d.name), "更换设备名请先 logout");
                    // Auto-start can restore the session before the CLI's up
                    // arrives. Leave its active stream and tunnel intact.
                    if !d.paused && self.config.is_some() {
                        return Ok(self.status());
                    }
                    self.paused(false).await?;
                    self.refresh(None).await?;
                } else {
                    self.register(server, name, grant, verifier).await?
                }
            }
            Command::Sync => {
                ensure!(self.active(), "请先启动同步");
                self.refresh(None).await?;
            }
            Command::Status => (),
            Command::Down => {
                self.paused(true).await?;
                if let Some(d) = &self.device {
                    ensure!(
                        d.request(&self.http, "pause").await?.status() == StatusCode::NO_CONTENT,
                        "设备已暂停，服务端尚未确认"
                    );
                }
            }
            Command::Logout => {
                self.paused(true).await?;
                if let Some(d) = &self.device {
                    let response = d.request(&self.http, "logout").await?;
                    ensure!(
                        response.status() == StatusCode::NO_CONTENT,
                        "服务端未确认退出，设备已暂停，请重试 logout"
                    );
                }
                self.clear(false).await?;
            }
            Command::Stop => {
                ensure!(
                    self.service.is_none(),
                    "系统服务由操作系统管理，请用 down 暂停设备"
                );
                self.tunnel.stop().await;
                if let Some(d) = &self.device
                    && !d.paused
                {
                    let _ = d.request(&self.http, "pause").await;
                }
                let mut status = self.status();
                status.state = "stopped".into();
                return Ok(status);
            }
        }
        Ok(self.status())
    }
    fn status(&self) -> Status {
        let d = self.device.as_ref();
        let state = match d {
            None if self.revoked => "revoked",
            None => "signed_out",
            Some(d) if d.paused => "paused",
            Some(_) if self.error.is_some() => "retrying",
            Some(d) if d.pairing.is_some() => "pending",
            Some(_) => "synced",
        };
        let pairing = d.and_then(|d| d.pairing.as_ref()).filter(|_| self.active());
        let config = self.config.as_ref().map(|cfg| {
            let elapsed = (now() - self.last_sync.unwrap_or_default()).max(0);
            let mut current = cfg.clone();
            current
                .scopes
                .retain(|r| r.expires_at > cfg.server_time + elapsed);
            current
        });
        Status {
            system_service: self.service.is_some(),
            policy_watch: matches!(self.next, NextSync::Watch(_)),
            state: state.into(),
            server: d.map(|v| v.server.clone()),
            name: d.map(|v| v.name.clone()),
            public_key: d.map(Device::public_key),
            pairing_code: pairing.map(|p| p.0.clone()),
            expires_at: pairing.map(|p| p.1),
            config,
            tunnel: Some(self.tunnel.status()),
            last_sync: self.last_sync,
            error: self.error.clone(),
        }
    }
    async fn handle(&mut self, mut stream: Stream) -> Result<bool> {
        ipc::authorize(&stream, self.service.as_ref())?;
        let command: Command = ipc::receive(&mut stream, 4096, Duration::from_secs(1)).await?;
        let stop = matches!(command, Command::Stop) && self.service.is_none();
        let result = self.command(command).await.map_err(|e| e.to_string());
        ipc::send(&mut stream, &result).await?;
        Ok(stop)
    }
}

fn settings() -> Result<Option<Service>> {
    let args: Vec<_> = env::args().skip(1).collect();
    match args.as_slice() {
        [] => Ok(None),
        [flag] if flag == "--service" => Ok(Some(Service::parse(None)?)),
        [flag, operator] if flag == "--service" => Ok(Some(Service::parse(Some(operator))?)),
        _ => bail!("用法: outpostd [--service [UID 或 SID]]"),
    }
}

async fn serve(
    service: Option<Service>,
    ready: impl FnOnce() -> Result<()>,
    shutdown: impl Future<Output = ()>,
) -> Result<()> {
    let dir = directory(service.is_some())?;
    let lock = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(dir.join("daemon.lock"))?;
    lock.try_lock().context("已有 outpostd 正在运行")?;
    let mut daemon = Daemon::open(dir.clone(), service)?;
    let listener = ipc::listen(&dir, daemon.service.as_ref())?;
    ready()?;
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => {
                daemon.tunnel.stop().await;
                if let Some(d) = &daemon.device && !d.paused {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(2), d.request(&daemon.http, "pause")
                    ).await;
                }
                break;
            }
            event = daemon.next.wait(), if daemon.active() => daemon.on_trigger(event).await,
            incoming = listener.accept() => {
                let stream = match incoming {
                    Ok(stream) => stream,
                    Err(e) if matches!(e.kind(), ErrorKind::Interrupted | ErrorKind::ConnectionAborted | ErrorKind::ConnectionReset | ErrorKind::BrokenPipe) => continue,
                    Err(e) => return Err(e.into()),
                };
                // A disconnected client or an invalid request must not stop the daemon.
                if let Ok(true) = daemon.handle(stream).await {
                    break;
                }
            }
        }
    }
    Ok(())
}

async fn shutdown() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut terminate) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = terminate.recv() => (),
                _ = tokio::signal::ctrl_c() => (),
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

fn main() -> Result<()> {
    let service = settings()?;
    #[cfg(windows)]
    if service.is_some() {
        return windows::dispatch();
    }
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(serve(service, || Ok(()), shutdown()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_secure_or_loopback_origins() {
        assert_eq!(
            origin("https://service.example/").unwrap(),
            "https://service.example"
        );
        assert!(origin("http://127.0.0.1:8700").is_ok());
        for url in [
            "http://outside.example",
            "https://user@service.example",
            "https://service.example/path",
            "file:///tmp/foo",
            "https://service.example/#login",
        ] {
            assert!(origin(url).is_err());
        }
    }

    fn console_device(server: String) -> Device {
        Device {
            operator: None,
            server,
            name: "test-device".into(),
            secret: [1; 32],
            token: "t".repeat(43),
            pairing: None,
            paused: false,
        }
    }

    fn synced_config() -> DeviceConfig {
        DeviceConfig {
            gateway: None,
            device_id: 1,
            tunnel_ip: None,
            subject: "alice".into(),
            username: None,
            revision: 1,
            server_time: now(),
            scopes: vec![Scope {
                cidr: "198.51.100.0/24".into(),
                expires_at: now() + 3600,
            }],
        }
    }

    #[tokio::test]
    async fn console_outage_keeps_synced_reports() -> Result<()> {
        let state = tempfile::tempdir()?;
        let mut daemon = Daemon::open(state.path().to_owned(), None)?;
        // Nothing listens there: the console is down or restarting.
        let closed = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?;
        daemon.device = Some(console_device(format!("http://{closed}")));
        daemon.config = Some(synced_config());
        daemon.last_sync = Some(now());

        daemon.on_trigger(WatchResult::Disconnected).await;
        assert!(daemon.config.is_some());
        assert!(daemon.refresh(None).await.is_err());
        let status = daemon.status();
        assert_eq!(status.state, "retrying");
        assert_eq!(status.error.as_deref(), Some(CONSOLE_UNAVAILABLE));
        assert_eq!(status.config.map(|c| c.scopes.len()), Some(1));
        Ok(())
    }

    #[tokio::test]
    async fn revoked_device_drops_synced_reports() -> Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let console = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await?;
            let mut request = [0; 4096];
            let _ = stream.read(&mut request).await?;
            stream
                .write_all(
                    b"HTTP/1.1 401 Unauthorized\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                )
                .await?;
            Ok::<_, std::io::Error>(())
        });
        let state = tempfile::tempdir()?;
        let mut daemon = Daemon::open(state.path().to_owned(), None)?;
        let device = console_device(format!("http://{address}"));
        save(state.path(), STATE, &device)?;
        daemon.device = Some(device);
        daemon.config = Some(synced_config());
        daemon.refresh(None).await?;
        assert!(!state.path().join(STATE).exists());
        console.await??;
        assert!(daemon.config.is_none());
        assert_eq!(daemon.status().state, "revoked");
        Ok(())
    }

    #[cfg(unix)]
    const OPERATOR: &str = "501";
    #[cfg(windows)]
    const OPERATOR: &str = "S-1-5-21-100-200-300-1001";

    #[tokio::test]
    async fn operator_cannot_stop_system_service() -> Result<()> {
        let state = tempfile::tempdir()?;
        let config = Service::parse(Some(OPERATOR))?;
        let mut daemon = Daemon::open(state.path().to_owned(), Some(config))?;
        let before = daemon.command(Command::Status).await?;
        assert!(before.system_service);
        assert!(before.server.is_none());
        assert!(daemon.command(Command::Stop).await.is_err());
        let missing_server = Command::Up {
            server: None,
            name: None,
            grant: None,
            verifier: None,
        };
        assert!(
            daemon
                .command(missing_server)
                .await
                .err()
                .unwrap()
                .to_string()
                .contains("--server")
        );
        assert_eq!(daemon.command(Command::Down).await?.state, "signed_out");
        assert!(!state.path().join(STATE).exists());
        Ok(())
    }

    #[tokio::test]
    async fn service_state_cannot_be_reused_by_another_operator() -> Result<()> {
        let state = tempfile::tempdir()?;
        let config = Service::parse(Some(OPERATOR))?;
        let device = Device {
            operator: config.operator.as_ref().cloned(),
            server: "https://console.example".into(),
            name: "test-device".into(),
            secret: [1; 32],
            token: String::new(),
            pairing: None,
            paused: true,
        };
        save(state.path(), STATE, &device)?;
        let open = |s| Daemon::open(state.path().to_owned(), s);
        assert!(open(None).is_err());
        assert!(open(Some(Service::parse(None)?)).is_err());
        let mut different = Service::parse(Some(OPERATOR))?;
        #[cfg(windows)]
        different.operator.as_mut().unwrap().push('2');
        #[cfg(unix)]
        {
            *different.operator.as_mut().unwrap() += 1;
        }
        assert!(open(Some(different)).is_err());
        assert_eq!(open(Some(config))?.status().state, "paused");
        Ok(())
    }
}
