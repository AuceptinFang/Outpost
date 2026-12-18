//! System service registration and local operator settings.
use anyhow::{Context, Result, bail, ensure};
use reqwest::Url;
use service_manager::{
    RestartPolicy, ServiceInstallCtx, ServiceManager, ServiceManagerKind, ServiceStartCtx,
    ServiceStopCtx, ServiceUninstallCtx,
};
use std::{env, path::PathBuf};

#[cfg(target_os = "macos")]
pub const NAME: &str = "org.outpost.outpostd";
#[cfg(not(target_os = "macos"))]
pub const NAME: &str = "outpostd";

#[cfg(unix)]
pub type Operator = u32;
#[cfg(windows)]
pub type Operator = String;

pub struct Service {
    pub operator: Option<Operator>,
}

pub fn origin(raw: &str) -> Result<String> {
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

impl Service {
    pub fn parse(operator: Option<&str>) -> Result<Self> {
        let Some(operator) = operator else {
            return Ok(Self { operator: None });
        };
        #[cfg(unix)]
        let operator = {
            let uid: u32 = operator.parse().context("操作账号需要数字 UID")?;
            ensure!(uid != u32::MAX, "UID 无效");
            (uid != 0).then_some(uid)
        };
        #[cfg(windows)]
        let operator = {
            // Only a numeric SID can be embedded in the pipe security descriptor.
            ensure!(
                operator.strip_prefix("S-1-").is_some_and(|s| s
                    .split('-')
                    .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))),
                "操作账号需要 Windows SID"
            );
            let service = Self {
                operator: Some(operator.to_owned()),
            };
            crate::ipc::descriptor(Some(&service))?;
            service.operator
        };
        Ok(Self { operator })
    }

    #[cfg(unix)]
    fn installing_user() -> Result<Self> {
        if let Ok(uid) = env::var("SUDO_UID")
            && !uid.is_empty()
        {
            return Self::parse(Some(&uid));
        }
        Ok(Self { operator: None })
    }

    #[cfg(windows)]
    fn installing_user() -> Result<Self> {
        use winsafe::{ConvertSidToStringSid, HPROCESS, TokenInfo, co};

        // The elevated installer and its unelevated desktop share a user SID.
        let token = HPROCESS::GetCurrentProcess().OpenProcessToken(co::TOKEN::QUERY)?;
        let TokenInfo::User(user) = token.GetTokenInformation(co::TOKEN_INFORMATION_CLASS::User)?
        else {
            bail!("无法确定安装账号");
        };
        let sid = ConvertSidToStringSid(user.User.Sid().context("无法确定安装账号 SID")?)?;
        Self::parse(Some(&sid))
    }
}

#[cfg(windows)]
pub fn windows_status() -> Result<Option<windows_service::service::ServiceStatus>> {
    use windows_service::{
        service::ServiceAccess,
        service_manager::{ServiceManager, ServiceManagerAccess},
    };
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    match manager.open_service(NAME, ServiceAccess::QUERY_STATUS) {
        Ok(s) => Ok(Some(s.query_status()?)),
        // ERROR_SERVICE_DOES_NOT_EXIST. Access denied must never select a user daemon.
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(1060) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

pub fn installed() -> Result<bool> {
    #[cfg(target_os = "linux")]
    return Ok(service_manager::systemd_global_dir_path()
        .join(format!("{NAME}.service"))
        .try_exists()?);
    #[cfg(target_os = "macos")]
    return Ok(PathBuf::from("/Library/LaunchDaemons")
        .join(format!("{NAME}.plist"))
        .try_exists()?);
    #[cfg(windows)]
    return Ok(windows_status()?.is_some());
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    Ok(false)
}

fn manager() -> Result<Box<dyn ServiceManager>> {
    let kind = if cfg!(target_os = "linux") {
        ServiceManagerKind::Systemd
    } else if cfg!(target_os = "macos") {
        ServiceManagerKind::Launchd
    } else if cfg!(windows) {
        ServiceManagerKind::Sc
    } else {
        bail!("当前平台不支持安装系统服务")
    };
    #[cfg(unix)]
    ensure!(
        rustix::process::geteuid().is_root(),
        "安装或卸载系统服务需要管理员权限"
    );
    Ok(<dyn ServiceManager>::target(kind))
}

// A privileged service must never execute a user-replaceable development build.
fn daemon_program() -> Result<PathBuf> {
    let exe = env::current_exe()?;
    // macOS reports the /usr/local/bin link itself, not the installed program.
    #[cfg(unix)]
    let exe = exe.canonicalize()?;
    let path = exe.with_file_name(format!("outpostd{}", env::consts::EXE_SUFFIX));
    ensure!(
        path.is_file(),
        "请将 outpostd 与 outpost-client 安装在同一目录"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        for entry in path.ancestors() {
            let meta = entry.symlink_metadata()?;
            ensure!(
                !meta.is_symlink() && meta.uid() == 0 && meta.mode() & 0o022 == 0,
                "{} 必须由 root 持有，且其他用户不可写",
                entry.display()
            );
        }
        ensure!(
            path.symlink_metadata()?.mode() & 0o111 != 0,
            "outpostd 缺少执行权限"
        );
    }
    #[cfg(windows)]
    {
        let programs = PathBuf::from(env::var_os("ProgramFiles").context("找不到 Program Files")?);
        ensure!(
            path.canonicalize()?.starts_with(programs.canonicalize()?),
            "请将两个程序安装到受保护的 Program Files 目录"
        );
    }
    Ok(path)
}

/// The protected directory holding both installed programs.
pub fn program_dir() -> Result<PathBuf> {
    Ok(daemon_program()?
        .parent()
        .context("找不到安装目录")?
        .to_path_buf())
}

fn install_context(program: PathBuf, service: Service) -> Result<ServiceInstallCtx> {
    let mut args = vec!["--service".into()];
    let operator = service.operator.map(|v| v.to_string());
    if let Some(op) = &operator {
        args.push(op.into());
    }
    #[cfg(target_os = "linux")]
    let contents = {
        let path = program.to_str().context("outpostd 路径需要 UTF-8")?;
        ensure!(
            path.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"/-_.".contains(&c)),
            "请使用不含空格或特殊字符的系统路径"
        );
        let exec = match &operator {
            Some(op) => format!("{path} --service {op}"),
            None => format!("{path} --service"),
        };
        Some(format!(
            include_str!("../../../packaging/linux/outpostd.service.in"),
            exec = exec
        ))
    };
    #[cfg(not(target_os = "linux"))]
    let contents = None;
    Ok(ServiceInstallCtx {
        label: NAME.parse()?,
        program,
        args,
        contents,
        username: None,
        working_directory: None,
        environment: None,
        autostart: true,
        restart_policy: if cfg!(windows) {
            RestartPolicy::Never
        } else {
            RestartPolicy::Always { delay_secs: None }
        },
    })
}

pub fn install() -> Result<()> {
    let manager = manager()?;
    ensure!(!installed()?, "outpostd 已注册，请先卸载原服务");
    let ctx = install_context(daemon_program()?, Service::installing_user()?)?;
    let label = ctx.label.clone();
    manager.install(ctx).context("注册 outpostd 失败")?;
    manager
        .start(ServiceStartCtx { label })
        .context("服务已注册，启动失败，请检查系统服务日志")?;
    println!("已注册 {NAME} 并请求启动。使用 outpost-client status 查看连接状态。");
    Ok(())
}

pub fn uninstall() -> Result<()> {
    let manager = manager()?;
    ensure!(installed()?, "未找到 outpostd 系统服务");
    let label: service_manager::ServiceLabel = NAME.parse()?;
    // launchd KeepAlive jobs must be unloaded directly, not stopped and restarted.
    #[cfg(windows)]
    let running = windows_status()?
        .is_some_and(|s| s.current_state == windows_service::service::ServiceState::Running);
    #[cfg(unix)]
    let running = !cfg!(target_os = "macos")
        && manager.status(service_manager::ServiceStatusCtx {
            label: label.clone(),
        })? == service_manager::ServiceStatus::Running;
    if running {
        manager.stop(ServiceStopCtx {
            label: label.clone(),
        })?;
    }
    manager.uninstall(ServiceUninstallCtx { label })?;
    #[cfg(unix)]
    ensure!(!installed()?, "未能移除系统服务配置");
    println!("已注销 {NAME}，保留设备身份。");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    const OPERATOR: &str = "501";
    #[cfg(windows)]
    const OPERATOR: &str = "S-1-5-21-100-200-300-1001";

    #[cfg(windows)]
    #[test]
    fn windows_install_binds_the_process_user_sid() -> Result<()> {
        let service = Service::installing_user()?;
        let sid = service.operator.clone().expect("missing operator SID");
        assert!(sid.starts_with("S-1-"));
        let ctx = install_context("outpostd.exe".into(), service)?;
        assert_eq!(ctx.args, ["--service", sid.as_str()]);
        Ok(())
    }

    #[test]
    fn registration_supports_zero_arg_and_detected_operator() -> Result<()> {
        let ctx = install_context("/usr/local/bin/outpostd".into(), Service::parse(None)?)?;
        assert!(ctx.autostart);
        assert_eq!(ctx.label.to_qualified_name(), NAME);
        assert_eq!(ctx.args, ["--service"]);
        assert!(ctx.environment.is_none());
        #[cfg(target_os = "linux")]
        {
            let unit = ctx.contents.unwrap();
            assert!(unit.contains("ExecStart=/usr/local/bin/outpostd --service\n"));
            assert!(unit.contains("DynamicUser=yes"));
            assert!(unit.contains("CapabilityBoundingSet=CAP_NET_ADMIN\n"));
            assert!(unit.contains("NoNewPrivileges=yes"));
        }
        let ctx = install_context(
            "/usr/local/bin/outpostd".into(),
            Service::parse(Some(OPERATOR))?,
        )?;
        assert_eq!(ctx.args, ["--service", OPERATOR]);
        #[cfg(target_os = "linux")]
        assert!(
            ctx.contents
                .unwrap()
                .contains("ExecStart=/usr/local/bin/outpostd --service 501\n")
        );
        Ok(())
    }

    #[test]
    fn rejects_invalid_service_arguments() {
        for id in ["", "501\nOther=1", "S-1-5-21)(A", "root", "4294967295"] {
            assert!(Service::parse(Some(id)).is_err());
        }
        assert!(origin("http://outside.example").is_err());
        assert!(origin("https://user@console.example").is_err());
    }
}
