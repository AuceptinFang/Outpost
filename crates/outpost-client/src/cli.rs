use anyhow::{Context, Result, bail, ensure};
use outpost_client::{Command, LocalRequest, Status, connect, directory, receive, send};
use std::{
    env,
    process::{Command as Process, Stdio},
    thread,
    time::Duration,
};
pub const HELP: &str = "outpost-client up [--server <服务地址>] [--name <设备名>]
outpost-client status | sync | down | logout | stop
以上命令均支持 --json。up 自动启动同目录的 outpostd。
outpost-client check <CIDR,...> | lab <mac|arch> <IP:port> | lab-tun <mac|arch> <IP:port> <vm-public-key> | --version";

pub fn run(mut args: Vec<String>) -> Result<()> {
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
    let dir = directory()?;
    let mut connection = connect(&dir);
    if connection.is_err()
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
            thread::sleep(Duration::from_millis(50));
            connection = connect(&dir);
            if connection.is_ok() || child.try_wait()?.is_some() {
                break;
            }
        }
    }
    let (mut stream, auth) =
        connection.context("无法连接本机 outpostd，请运行 up 或前台启动 outpostd 查看错误")?;
    send(&mut stream, &LocalRequest { auth, command })?;
    let result: Result<Status, String> = receive(&mut stream, 4 * 1024 * 1024)?;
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
    println!("{label}");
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
            println!("网关登记地址  {}（未建立隧道）", gateway.endpoint);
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
