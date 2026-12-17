//! Device registration and policy sync. Does not install OS routes or change traffic.
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use boringtun::x25519::{PublicKey, StaticSecret};
use outpost_client::{Channel, Command, LocalRequest, Status, directory, receive, save, send};
use outpost_protocol::device::{DeviceConfig, Pairing, Registration};
use rand_core::{OsRng, RngCore};
use reqwest::{
    StatusCode, Url,
    blocking::{Client, Response},
};
use serde::{Deserialize, Serialize};
use std::{
    env, fs,
    io::{ErrorKind, Read},
    net::{Ipv4Addr, TcpListener, TcpStream},
    path::PathBuf,
    sync::mpsc,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const STATE: &str = "device.json";
fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}
fn origin(raw: &str) -> Result<String> {
    let url = Url::parse(raw).context("服务地址格式不正确")?;
    let secure = url.scheme() == "https"
        || (url.scheme() == "http"
            && matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]")));
    ensure!(
        secure
            && url.path() == "/"
            && url.query().is_none()
            && url.fragment().is_none()
            && url.username().is_empty()
            && url.password().is_none(),
        "请使用 HTTPS 服务地址，本机回环地址可用 HTTP"
    );
    Ok(url.origin().ascii_serialization())
}
#[derive(Serialize, Deserialize)]
struct Device {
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
    fn request(&self, http: &Client, action: &str) -> Result<Response> {
        Ok(http
            .post(format!("{}/api/v1/client/{action}", self.server))
            .bearer_auth(&self.token)
            .send()?)
    }
}

struct Daemon {
    dir: PathBuf,
    http: Client,
    device: Option<Device>,
    config: Option<DeviceConfig>,
    last_sync: Option<i64>,
    due: Instant,
    error: Option<String>,
    revoked: bool,
}
impl Daemon {
    fn open(dir: PathBuf) -> Result<Self> {
        let device = match fs::read(dir.join(STATE)) {
            Ok(bytes) => {
                let d: Device = serde_json::from_slice(&bytes).context("设备文件损坏")?;
                ensure!(d.server == origin(&d.server)?, "服务地址无效");
                Some(d)
            }
            Err(e) if e.kind() == ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        let http = Client::builder()
            .timeout(Duration::from_secs(8))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self {
            dir,
            http,
            device,
            config: None,
            last_sync: None,
            due: Instant::now(),
            error: None,
            revoked: false,
        })
    }
    fn register(&mut self, server: Option<String>, name: Option<String>) -> Result<()> {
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
            .json(&Registration {
                name: device.name.clone(),
                platform: env::consts::OS.into(),
                public_key: device.public_key(),
            })
            .send()?;
        match response.status() {
            StatusCode::OK => (),
            StatusCode::FORBIDDEN => bail!("管理员已关闭设备注册"),
            StatusCode::NOT_FOUND => bail!("服务端未开启 OIDC 设备注册"),
            status => bail!("注册失败，HTTP {status}"),
        }
        let p: Pairing = serde_json::from_reader(response.take(4096))?;
        ensure!(
            p.code.len() == 12
                && p.code.bytes().all(|c| c.is_ascii_hexdigit())
                && p.token.len() == 43,
            "服务端配对响应无效"
        );
        device.token = p.token;
        device.pairing = Some((p.code, p.expires_at));
        save(&self.dir, STATE, &device)?;
        self.device = Some(device);
        self.due = Instant::now() + Duration::from_secs(2);
        self.revoked = false;
        self.error = None;
        Ok(())
    }
    fn clear(&mut self, revoked: bool) -> Result<()> {
        self.config = None;
        self.error = None;
        self.last_sync = None;
        if self.device.is_some() {
            fs::remove_file(self.dir.join(STATE))?
        }
        self.device = None;
        self.revoked = revoked;
        Ok(())
    }
    fn sync(&mut self) -> Result<()> {
        let device = self.device.as_mut().context("请先登录")?;
        ensure!(!device.paused, "设备已暂停，请先执行 up");
        let response = device.request(&self.http, "sync")?;
        match response.status() {
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => return self.clear(true),
            StatusCode::ACCEPTED if device.pairing.is_some() => {
                self.due = Instant::now() + Duration::from_secs(2);
                self.error = None;
            }
            StatusCode::OK => {
                let cfg: DeviceConfig = serde_json::from_reader(response.take(2 * 1024 * 1024))?;
                ensure!((5..=120).contains(&cfg.sync_seconds), "配置无效");
                if device.pairing.is_some() {
                    device.pairing = None;
                    save(&self.dir, STATE, device)?;
                }
                self.due = Instant::now() + Duration::from_secs(cfg.sync_seconds.into());
                self.last_sync = Some(now());
                self.config = Some(cfg);
                self.error = None;
            }
            status => bail!("同步失败，HTTP {status}"),
        }
        Ok(())
    }
    fn refresh(&mut self) -> Result<()> {
        if let Err(e) = self.sync() {
            self.config = None;
            self.error = Some("服务端不可用，5 秒后重试".into());
            self.due = Instant::now() + Duration::from_secs(5);
            return Err(e);
        }
        Ok(())
    }
    fn active(&self) -> bool {
        self.device.as_ref().is_some_and(|d| !d.paused)
    }
    fn paused(&mut self, value: bool) -> Result<()> {
        if let Some(d) = self.device.as_mut() {
            d.paused = value;
            save(&self.dir, STATE, d)?;
        }
        self.config = None;
        self.error = None;
        Ok(())
    }
    fn command(&mut self, cmd: Command) -> Result<Status> {
        match cmd {
            Command::Up { server, name } => {
                if let Some(d) = &self.device {
                    if let Some(s) = server {
                        ensure!(origin(&s)? == d.server, "更换服务端前请先 logout")
                    }
                    ensure!(name.is_none_or(|n| n == d.name), "更换设备名请先 logout");
                    self.paused(false)?;
                    self.refresh()?;
                } else {
                    self.register(server, name)?
                }
            }
            Command::Sync => {
                ensure!(self.active(), "请先启动同步");
                self.refresh()?;
            }
            Command::Status => (),
            Command::Down => {
                self.paused(true)?;
                if let Some(d) = &self.device {
                    ensure!(
                        d.request(&self.http, "pause")?.status() == StatusCode::NO_CONTENT,
                        "设备已暂停，服务端尚未确认"
                    );
                }
            }
            Command::Logout => {
                self.paused(true)?;
                if let Some(d) = &self.device {
                    let response = d.request(&self.http, "logout")?;
                    ensure!(
                        response.status() == StatusCode::NO_CONTENT,
                        "服务端未确认退出，设备已暂停，请重试 logout"
                    );
                }
                self.clear(false)?;
            }
            Command::Stop => {
                if let Some(d) = &self.device
                    && !d.paused
                {
                    let _ = d.request(&self.http, "pause");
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
            state: state.into(),
            server: d.map(|v| v.server.clone()),
            name: d.map(|v| v.name.clone()),
            public_key: d.map(Device::public_key),
            pairing_code: pairing.map(|p| p.0.clone()),
            expires_at: pairing.map(|p| p.1),
            config,
            last_sync: self.last_sync,
            error: self.error.clone(),
        }
    }
    fn handle(&mut self, mut stream: TcpStream, auth: &str) -> Result<bool> {
        stream.set_read_timeout(Some(Duration::from_secs(1)))?;
        stream.set_write_timeout(Some(Duration::from_secs(1)))?;
        let req: LocalRequest = receive(&mut stream, 4096)?;
        ensure!(req.auth == auth, "unauthorized");
        let stop = matches!(req.command, Command::Stop);
        let result = self.command(req.command).map_err(|e| e.to_string());
        send(&mut stream, &result)?;
        Ok(stop)
    }
}

fn main() -> Result<()> {
    let dir = directory()?;
    let lock = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(dir.join("daemon.lock"))?;
    lock.try_lock().context("已有 outpostd 正在运行")?;
    let mut daemon = Daemon::open(dir.clone())?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let port = listener.local_addr()?.port();
    // Sleep until a control request or the next scheduled sync, even when paused.
    let (tx, rx) = mpsc::sync_channel(4);
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { break };
            if tx.send(stream).is_err() {
                break;
            }
        }
    });
    let mut secret = [0; 32];
    OsRng.fill_bytes(&mut secret);
    let channel = Channel {
        port,
        auth: STANDARD.encode(secret),
    };
    save(&dir, "control.json", &channel)?;
    loop {
        if daemon.active() && Instant::now() >= daemon.due {
            let _ = daemon.refresh();
        }
        let stream = if daemon.active() {
            match rx.recv_timeout(daemon.due.saturating_duration_since(Instant::now())) {
                Ok(s) => s,
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(e) => return Err(e.into()),
            }
        } else {
            rx.recv()?
        };
        if daemon.handle(stream, &channel.auth).unwrap_or(false) {
            break;
        }
    }
    fs::remove_file(dir.join("control.json"))?;
    Ok(())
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
}
