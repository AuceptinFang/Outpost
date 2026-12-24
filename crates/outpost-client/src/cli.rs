use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use outpost_client::{Command, Status, directory, ipc, service, update};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::{
    env,
    net::Ipv4Addr,
    path::Path,
    process::{Command as Process, Stdio},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

pub const HELP: &str = "outpost-client up [--server <控制台地址>]   连接，首次需要地址
outpost-client down                        断开
outpost-client status                      查看状态
outpost-client update                      升级
outpost-client logout                      退出登录
outpost-client uninstall                   卸载";

fn has_desktop_browser() -> bool {
    if env::var_os("SSH_CONNECTION").is_some() || env::var_os("SSH_TTY").is_some() {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        env::var_os("DISPLAY").is_some() || env::var_os("WAYLAND_DISPLAY").is_some()
    }
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    {
        true
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        false
    }
}

#[cfg(windows)]
fn open_browser(url: &str) -> Result<()> {
    use winsafe::{CoInitializeEx, HWND, co, prelude::*};

    // Pass the entire URL to the registered handler. The query contains '&'.
    let _com = CoInitializeEx(co::COINIT::APARTMENTTHREADED | co::COINIT::DISABLE_OLE1DDE)?;
    HWND::NULL
        .ShellExecute("open", url, None, None, co::SW::SHOWNORMAL)
        .context("无法打开系统浏览器")
}

#[cfg(not(windows))]
fn open_browser(url: &str) -> Result<()> {
    #[cfg(target_os = "macos")]
    let status = Process::new("/usr/bin/open")
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    #[cfg(target_os = "linux")]
    let status = Process::new("xdg-open")
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let status = bail!("unsupported platform");
    ensure!(status.success(), "无法打开系统浏览器");
    Ok(())
}

fn parse_callback_query(request: &str, expected_state: &str) -> Option<String> {
    let first = request.lines().next()?;
    let mut parts = first.split_ascii_whitespace();
    if parts.next()? != "GET" {
        return None;
    }
    let target = parts.next()?;
    let query = target.strip_prefix("/callback?")?;
    let (mut grant, mut state) = (None, None);
    for pair in query.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        match k {
            "grant" => grant = Some(v),
            "state" => state = Some(v),
            _ => (),
        }
    }
    let grant = grant.filter(|g| {
        (32..=128).contains(&g.len())
            && g.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    })?;
    (state == Some(expected_state)).then(|| grant.to_owned())
}

async fn loopback_login(
    origin: &str,
    launch: impl FnOnce(&str) -> Result<()>,
) -> Result<Option<(String, String)>> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let port = listener.local_addr()?.port();
    let mut raw_state = [0u8; 24];
    let mut raw_verifier = [0u8; 32];
    OsRng.fill_bytes(&mut raw_state);
    OsRng.fill_bytes(&mut raw_verifier);
    let state = URL_SAFE_NO_PAD.encode(raw_state);
    let verifier = URL_SAFE_NO_PAD.encode(raw_verifier);
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let url = format!("{origin}/auth/cli?port={port}&state={state}&challenge={challenge}");

    if launch(&url).is_err() {
        return Ok(None);
    }
    println!("正在浏览器中完成登录，若未自动打开请访问:\n{url}");

    let deadline = Instant::now() + Duration::from_secs(180);
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            bail!("等待浏览器登录超时，可使用 --no-browser 改用配对链接");
        }
        let Ok(accepted) = tokio::time::timeout(remaining, listener.accept()).await else {
            bail!("等待浏览器登录超时，可使用 --no-browser 改用配对链接");
        };
        let (mut socket, _) = accepted?;
        let mut buf = [0u8; 4096];
        let n = match tokio::time::timeout(Duration::from_secs(2), socket.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => n,
            _ => continue,
        };
        let req = String::from_utf8_lossy(&buf[..n]);
        if let Some(grant) = parse_callback_query(&req, &state) {
            let body = "<!doctype html><meta charset=\"utf-8\"><title>Outpost</title><body style=\"font-family:system-ui;display:grid;place-items:center;min-height:80vh\"><p>Outpost 登录成功，可以关闭此标签页。</p></body>";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = socket.write_all(resp.as_bytes()).await;
            let _ = socket.shutdown().await;
            return Ok(Some((grant, verifier)));
        }
        let _ = socket
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
    }
}

async fn connect_daemon(
    system: bool,
    user_dir: Option<&Path>,
    autostart: bool,
) -> Result<interprocess::local_socket::tokio::Stream> {
    let mut connection = ipc::connect(user_dir).await;
    if !system && connection.is_err() && autostart {
        let exe =
            env::current_exe()?.with_file_name(format!("outpostd{}", env::consts::EXE_SUFFIX));
        let mut process = Process::new(exe);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            process.creation_flags(0x0800_0000);
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            process.process_group(0);
        }
        // Do not pass any server-side SSO configuration to a background process.
        for (k, _) in env::vars_os() {
            if k.to_string_lossy().starts_with("OUTPOST_OIDC_") {
                process.env_remove(k);
            }
        }
        let mut child = process
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .context("启动 outpostd 失败，请将两个程序放在同一目录")?;
        for _ in 0..80 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            connection = ipc::connect(user_dir).await;
            if connection.is_ok() || child.try_wait()?.is_some() {
                break;
            }
        }
    }
    connection.context(if system {
        "无法连接 outpostd 系统服务，请检查服务状态和本机操作权限"
    } else {
        "无法连接本机 outpostd，请运行 up 或前台启动 outpostd 查看错误"
    })
}

async fn request(
    system: bool,
    user_dir: Option<&Path>,
    autostart: bool,
    command: Command,
) -> Result<Status> {
    let mut stream = connect_daemon(system, user_dir, autostart).await?;
    ipc::send(&mut stream, &command).await?;
    let result: Result<Status, String> =
        ipc::receive(&mut stream, 4 * 1024 * 1024, Duration::from_secs(22))
            .await
            .context("未收到 outpostd 响应，请检查本机操作权限")?;
    result.map_err(anyhow::Error::msg)
}

fn print_status(s: Status) -> Result<()> {
    let label = match s.state.as_str() {
        "signed_out" => "未登录",
        "pending" => "等待网页确认",
        "paused" => "已暂停",
        "synced" => "配置已同步",
        "retrying" => "控制台暂时不可用，隧道按已同步的报备继续运行",
        "stopped" => "守护进程已退出",
        "revoked" => "授权已失效，请重新登录",
        _ => "未知",
    };
    println!(
        "{label}  {}",
        if s.system_service {
            "系统服务"
        } else {
            "用户进程"
        }
    );
    if let Some(server) = s.server {
        println!("服务端  {server}");
        if let Some(code) = s.pairing_code {
            ensure!(code.is_ascii() && code.len() == 12, "配对码无效");
            println!(
                "打开 {server}/#/devices?code={}-{}-{} 确认绑定\n公钥  {}",
                &code[..4],
                &code[4..8],
                &code[8..],
                s.public_key.unwrap_or_default()
            );
        }
    }
    if let Some(c) = s.config {
        println!(
            "设备 #{}  {}   账号 {}   策略变更时同步",
            c.device_id,
            s.name.unwrap_or_default(),
            c.username
                .as_deref()
                .filter(|u| !u.is_empty())
                .unwrap_or(c.subject.as_str())
                .escape_debug(),
        );
        if let Some(gateway) = c.gateway {
            println!("出口地址  {}", gateway.endpoint);
        }
        if let Some(t) = s.tunnel {
            let state = match t.state.as_str() {
                "connected" => "已连接",
                "connecting" => "正在握手",
                "idle" => "待机（无有效报备或未配置出口）",
                "disabled" => "未启用（请运行 sudo outpost-client install 安装系统服务）",
                "error" => "异常",
                other => other,
            };
            print!("透明隧道  {state}");
            if let (Some(iface), Some(ip)) = (t.interface, t.tunnel_ip) {
                print!("   {iface} ({ip})");
            }
            if let Some(age) = t.handshake_age_seconds {
                print!("   上次握手 {age} 秒前");
            }
            if t.tx_packets > 0 || t.rx_packets > 0 {
                print!("   发 {} 包 / 收 {} 包", t.tx_packets, t.rx_packets);
            }
            println!();
            if let Some(err) = t.error {
                eprintln!("隧道错误  {err}");
            }
        }
        for r in c.scopes {
            println!("报备范围  {}   到期 Unix 时间 {}", r.cidr, r.expires_at)
        }
    }
    if let Some(err) = s.error.filter(|_| s.state != "retrying") {
        eprintln!("{err}")
    }
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
pub async fn run(mut args: Vec<String>) -> Result<()> {
    match args.as_slice() {
        [cmd] if cmd == "install" => return service::install(),
        [cmd] if cmd == "uninstall" => return service::uninstall(),
        [cmd] if cmd == "update" => return update::run(false).await,
        [cmd, flag] if cmd == "update" && flag == "--check" => return update::run(true).await,
        _ => (),
    }
    let json = args.iter().any(|v| v == "--json");
    args.retain(|v| v != "--json");
    let no_browser = args.iter().any(|v| v == "--no-browser");
    args.retain(|v| v != "--no-browser");

    let command = match args.as_slice() {
        [cmd, options @ ..] if cmd == "up" => {
            let (mut server, mut name) = (None, None);
            for chunk in options.chunks(2) {
                match chunk {
                    [key, val] if key == "--server" && server.is_none() => {
                        server = Some(val.clone())
                    }
                    [key, val] if key == "--name" && name.is_none() => name = Some(val.clone()),
                    _ => bail!(HELP),
                }
            }
            Command::Up {
                server,
                name,
                grant: None,
                verifier: None,
            }
        }
        [cmd] if !no_browser => match cmd.as_str() {
            "status" => Command::Status,
            "sync" => Command::Sync,
            "down" => Command::Down,
            "logout" => Command::Logout,
            "stop" => Command::Stop,
            _ => bail!(HELP),
        },
        _ => bail!(HELP),
    };

    // Only an explicit per-user profile can override an installed service.
    let system = env::var_os("OUTPOST_CLIENT_DIR").is_none() && service::installed()?;
    let user_dir = if system {
        None
    } else {
        Some(directory(false)?)
    };
    let autostart = matches!(
        command,
        Command::Up { .. } | Command::Logout | Command::Down
    );

    let mut command = command;
    if !json
        && let Command::Up {
            server: Some(raw_server),
            grant,
            verifier,
            ..
        } = &mut command
    {
        let current = request(system, user_dir.as_deref(), true, Command::Status).await?;
        let needs_registration = matches!(current.state.as_str(), "signed_out" | "revoked");
        if needs_registration && !no_browser && has_desktop_browser() {
            let origin = service::origin(raw_server)?;
            if let Some((g, v)) = loopback_login(&origin, open_browser).await? {
                *raw_server = origin;
                *grant = Some(g);
                *verifier = Some(v);
            }
        }
    }

    let mut s = request(system, user_dir.as_deref(), autostart, command).await?;
    if json {
        println!("{}", serde_json::to_string(&s)?);
        return Ok(());
    }

    // In 1-click fallback mode, open/print the direct pre-filled URL and wait for approval.
    if s.state == "pending"
        && let (Some(server), Some(code)) = (s.server.clone(), s.pairing_code.clone())
        && code.len() == 12
    {
        let url = format!(
            "{server}/#/devices?code={}-{}-{}",
            &code[..4],
            &code[4..8],
            &code[8..]
        );
        if !no_browser && has_desktop_browser() {
            let _ = open_browser(&url);
        }
        println!(
            "打开 {url} 确认绑定\n公钥  {}\n等待网页确认…",
            s.public_key.as_deref().unwrap_or_default()
        );
        let deadline = Instant::now() + Duration::from_secs(300);
        while Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(1500)).await;
            let next = request(system, user_dir.as_deref(), false, Command::Status).await?;
            if next.state != "pending" {
                s = next;
                break;
            }
        }
    }

    print_status(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn browser_receives_complete_login_url_and_can_return_grant() -> Result<()> {
        let (send, recv) = tokio::sync::oneshot::channel();
        let login = loopback_login("https://console.example", |url| {
            send.send(reqwest::Url::parse(url)?).unwrap();
            Ok(())
        });
        let grant = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-abc";
        let browser = async {
            let url = recv.await?;
            assert_eq!(url.path(), "/auth/cli");
            let query: std::collections::HashMap<_, _> = url.query_pairs().collect();
            let port = query["port"].parse::<u16>()?;
            let mut socket = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await?;
            let request = format!(
                "GET /callback?grant={grant}&state={} HTTP/1.1\r\n\r\n",
                query["state"]
            );
            socket.write_all(request.as_bytes()).await?;
            let mut response = String::new();
            socket.read_to_string(&mut response).await?;
            assert!(response.starts_with("HTTP/1.1 200"));
            Ok::<_, anyhow::Error>(query["challenge"].to_string())
        };
        let (result, challenge) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::try_join!(login, browser)
        })
        .await??;
        let (received, verifier) = result.unwrap();
        assert_eq!(received, grant);
        assert_eq!(challenge, URL_SAFE_NO_PAD.encode(Sha256::digest(verifier)));
        Ok(())
    }

    #[test]
    fn parses_valid_loopback_callback_and_rejects_mismatched_state() {
        let state = "abcdefghijklmnop1234567890";
        let grant = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-abc";
        let req = format!(
            "GET /callback?grant={grant}&state={state} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
        );
        assert_eq!(parse_callback_query(&req, state).as_deref(), Some(grant));
        assert_eq!(parse_callback_query(&req, "wrong-state"), None);
        assert_eq!(
            parse_callback_query("GET /favicon.ico HTTP/1.1\r\n\r\n", state),
            None
        );
        assert_eq!(
            parse_callback_query(
                &format!("POST /callback?grant={grant}&state={state} HTTP/1.1\r\n\r\n"),
                state
            ),
            None
        );
    }
}
