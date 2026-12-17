use anyhow::{Context, Result, bail, ensure};
use outpost_client::{Command, Status, directory, ipc, service};
use std::{
    env,
    process::{Command as Process, Stdio},
    time::Duration,
};
pub const HELP: &str = "outpost-client up [--server <服务地址>] [--name <设备名>]
outpost-client status | sync | down | logout | stop
以上命令均支持 --json。系统服务由操作系统启动，stop 只用于用户进程。
outpost-client install | uninstall
outpost-client check <CIDR,...> | lab <mac|arch> <IP:port> | lab-tun <mac|arch> <IP:port> <vm-public-key> | --version";

#[tokio::main(flavor = "current_thread")]
pub async fn run(mut args: Vec<String>) -> Result<()> {
    match args.as_slice() {
        [cmd] if cmd == "install" => return service::install(),
        [cmd] if cmd == "uninstall" => return service::uninstall(),
        _ => (),
    }
    let json = args.iter().any(|v| v == "--json");
    args.retain(|v| v != "--json");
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
            Command::Up { server, name }
        }
        [cmd] => match cmd.as_str() {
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
    let mut connection = ipc::connect(user_dir.as_deref()).await;
    if !system
        && connection.is_err()
        && matches!(
            command,
            Command::Up { .. } | Command::Logout | Command::Down
        )
    {
        let exe =
            env::current_exe()?.with_file_name(format!("outpostd{}", env::consts::EXE_SUFFIX));
        let mut process = Process::new(exe);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            process.creation_flags(0x08000000);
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
            connection = ipc::connect(user_dir.as_deref()).await;
            if connection.is_ok() || child.try_wait()?.is_some() {
                break;
            }
        }
    }
    let mut stream = connection.context(if system {
        "无法连接 outpostd 系统服务，请检查服务状态和本机操作权限"
    } else {
        "无法连接本机 outpostd，请运行 up 或前台启动 outpostd 查看错误"
    })?;
    ipc::send(&mut stream, &command).await?;
    let result: Result<Status, String> =
        ipc::receive(&mut stream, 4 * 1024 * 1024, Duration::from_secs(22))
            .await
            .context("未收到 outpostd 响应，请检查本机操作权限")?;
    let s = result.map_err(anyhow::Error::msg)?;
    if json {
        println!("{}", serde_json::to_string(&s)?);
        return Ok(());
    }
    let label = match s.state.as_str() {
        "signed_out" => "未登录",
        "pending" => "等待网页确认",
        "paused" => "已暂停",
        "synced" => "配置已同步",
        "retrying" => "同步失败，正在重试",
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
                "打开 {server}/#/devices 登录，在「添加设备」中输入 {}-{}-{}\n公钥  {}",
                &code[..4],
                &code[4..8],
                &code[8..],
                s.public_key.unwrap_or_default()
            );
        }
    }
    if let Some(c) = s.config {
        println!(
            "设备 #{}  {}   账号 {}   每 {} 秒同步",
            c.device_id,
            s.name.unwrap_or_default(),
            c.subject.escape_debug(),
            c.sync_seconds
        );
        if let Some(gateway) = c.gateway {
            println!("网关地址  {}", gateway.endpoint);
        }
        if let Some(t) = s.tunnel {
            let state = match t.state.as_str() {
                "connected" => "已连接",
                "connecting" => "正在握手",
                "idle" => "待机（无有效报备或未配置网关）",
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
    if let Some(err) = s.error {
        eprintln!("{err}")
    }
    Ok(())
}
