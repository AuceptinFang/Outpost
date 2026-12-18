//! One bounded JSON request per local connection. Authenticate the caller
//! before reading the request. Never trust an ID supplied in the payload.
use crate::service::Service;
use anyhow::{Context, Result, ensure};
use interprocess::local_socket::{
    ListenerOptions, Name,
    tokio::{Listener, Stream, prelude::*},
};
use serde::{Serialize, de::DeserializeOwned};
use std::{path::Path, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};

#[cfg(target_os = "linux")]
const SYSTEM_SOCKET: &str = "/run/outpostd/control.sock";
#[cfg(all(unix, not(target_os = "linux")))]
const SYSTEM_SOCKET: &str = "/var/run/outpostd/control.sock";

#[cfg(unix)]
fn socket_path(user_dir: Option<&Path>) -> std::path::PathBuf {
    user_dir
        .map(|dir| dir.join("control.sock"))
        .unwrap_or_else(|| SYSTEM_SOCKET.into())
}

#[cfg(unix)]
fn service_socket_owner() -> Result<u32> {
    use std::os::unix::fs::MetadataExt;
    let parent = Path::new(SYSTEM_SOCKET)
        .parent()
        .unwrap()
        .symlink_metadata()?;
    ensure!(
        parent.is_dir() && parent.mode() & 0o022 == 0,
        "系统控制目录权限异常"
    );
    #[cfg(target_os = "macos")]
    ensure!(parent.uid() == 0, "系统控制目录应归 root 所有");
    Ok(parent.uid())
}

#[cfg(unix)]
fn name(user_dir: Option<&Path>) -> Result<Name<'static>> {
    Ok(socket_path(user_dir)
        .to_fs_name::<interprocess::local_socket::GenericFilePath>()?
        .into_owned())
}

#[cfg(windows)]
fn name(user_dir: Option<&Path>) -> Result<Name<'static>> {
    use sha2::{Digest, Sha256};
    let pipe = match user_dir {
        None => "outpostd".to_owned(),
        Some(dir) => format!(
            "outpostd-{:x}",
            Sha256::digest(dir.as_os_str().as_encoded_bytes())
        ),
    };
    Ok(pipe
        .to_ns_name::<interprocess::local_socket::GenericNamespaced>()?
        .into_owned())
}

#[cfg(windows)]
fn pipe_acl(service: Option<&Service>) -> String {
    match service {
        Some(Service {
            operator: Some(sid),
        }) => {
            format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{sid})")
        }
        // Existing installations with only --service have no trusted operator SID.
        Some(Service { operator: None }) => "D:P(A;;GA;;;SY)(A;;GA;;;BA)".to_owned(),
        None => "D:P(A;;GA;;;SY)(A;;GA;;;OW)".to_owned(),
    }
}

#[cfg(windows)]
pub(crate) fn descriptor(
    service: Option<&Service>,
) -> Result<interprocess::os::windows::security_descriptor::SecurityDescriptor> {
    use interprocess::os::windows::security_descriptor::SecurityDescriptor;
    use widestring::U16CString;
    Ok(SecurityDescriptor::deserialize(&U16CString::from_str(
        pipe_acl(service),
    )?)?)
}

/// The caller must already hold the daemon lock. System sockets live under
/// the service manager's runtime directory, separate from private state.
pub fn listen(dir: &Path, service: Option<&Service>) -> Result<Listener> {
    let user_dir = service.is_none().then_some(dir);
    let opts = ListenerOptions::new().name(name(user_dir)?);
    #[cfg(unix)]
    {
        use std::{
            fs,
            os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
        };
        let path = socket_path(user_dir);
        if service.is_some() {
            // systemd provides RuntimeDirectory. launchd needs its own root-owned directory.
            #[cfg(target_os = "macos")]
            {
                use std::os::unix::fs::DirBuilderExt;
                ensure!(
                    rustix::process::geteuid().is_root(),
                    "系统服务需要由 launchd 启动"
                );
                fs::DirBuilder::new()
                    .mode(0o755)
                    .recursive(true)
                    .create(path.parent().unwrap())?;
            }
            ensure!(
                service_socket_owner()? == rustix::process::geteuid().as_raw(),
                "系统控制目录不属于服务账号"
            );
        }
        if let Ok(meta) = path.symlink_metadata() {
            ensure!(
                meta.file_type().is_socket() && meta.uid() == rustix::process::geteuid().as_raw(),
                "拒绝覆盖非本服务的文件 {}",
                path.display()
            );
            fs::remove_file(&path)?;
        }
        let listener = opts.create_tokio()?;
        // Even if any local user can connect, only the configured UID or
        // root can send a command. The check also works on macOS.
        fs::set_permissions(
            &path,
            fs::Permissions::from_mode(if service.is_some() { 0o666 } else { 0o600 }),
        )?;
        Ok(listener)
    }
    #[cfg(windows)]
    {
        use interprocess::os::windows::local_socket::ListenerOptionsExt;
        Ok(opts
            .security_descriptor(descriptor(service)?)
            .create_tokio()?)
    }
}

pub fn authorize(stream: &Stream, service: Option<&Service>) -> Result<()> {
    #[cfg(unix)]
    {
        let uid = stream.peer_creds()?.euid().context("无法确定本机用户")?;
        let allowed = match service {
            Some(s) => uid == 0 || s.operator.is_some_and(|op| uid == op),
            None => uid == rustix::process::geteuid().as_raw(),
        };
        ensure!(allowed, "无权操作本机 Outpost 服务");
    }
    // The Windows kernel checks the named pipe DACL before accepting a client.
    #[cfg(windows)]
    let _ = (stream, service);
    Ok(())
}

pub async fn connect(user_dir: Option<&Path>) -> Result<Stream> {
    let stream = timeout(Duration::from_secs(2), Stream::connect(name(user_dir)?)).await??;
    #[cfg(unix)]
    {
        let owner = if user_dir.is_some() {
            rustix::process::geteuid().as_raw()
        } else {
            service_socket_owner()?
        };
        ensure!(
            stream.peer_creds()?.euid() == Some(owner),
            "本机服务身份不匹配"
        );
    }
    #[cfg(windows)]
    if user_dir.is_none() {
        let pid = crate::service::windows_status()?
            .and_then(|s| s.process_id)
            .context("服务未运行")?;
        ensure!(
            stream.peer_creds()?.pid() == Some(pid),
            "命名管道与系统服务身份不匹配"
        );
    }
    Ok(stream)
}

pub async fn send(stream: &mut Stream, value: &impl Serialize) -> Result<()> {
    let body = serde_json::to_vec(value)?;
    timeout(Duration::from_secs(2), async {
        stream.write_u32(u32::try_from(body.len())?).await?;
        stream.write_all(&body).await?;
        stream.flush().await?;
        Ok::<_, anyhow::Error>(())
    })
    .await?
}

pub async fn receive<T: DeserializeOwned>(
    stream: &mut Stream,
    limit: usize,
    wait: Duration,
) -> Result<T> {
    timeout(wait, async {
        let n = stream.read_u32().await? as usize;
        ensure!(n <= limit, "本机消息过大");
        let mut buf = vec![0; n];
        stream.read_exact(&mut buf).await?;
        Ok(serde_json::from_slice(&buf)?)
    })
    .await?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Command;

    #[cfg(windows)]
    #[test]
    fn system_pipe_grants_access_only_to_admins_system_and_configured_operator() -> Result<()> {
        let legacy = Service::parse(None)?;
        descriptor(Some(&legacy))?;
        assert_eq!(pipe_acl(Some(&legacy)), "D:P(A;;GA;;;SY)(A;;GA;;;BA)");
        let sid = "S-1-5-21-100-200-300-1001";
        let service = Service::parse(Some(sid))?;
        assert_eq!(
            pipe_acl(Some(&service)),
            format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{sid})")
        );
        Ok(())
    }

    #[tokio::test]
    async fn local_transport_round_trip_and_bounds() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let listener = listen(dir.path(), None)?;
        let (client, server) = tokio::try_join!(connect(Some(dir.path())), async {
            Ok::<_, anyhow::Error>(listener.accept().await?)
        })?;
        let (mut client, mut server) = (client, server);
        authorize(&server, None)?;
        #[cfg(unix)]
        {
            let uid = rustix::process::geteuid().as_raw();
            let same = Service {
                operator: Some(uid),
            };
            authorize(&server, Some(&same))?;
            if uid != 0 {
                let other = Service {
                    operator: Some(uid - 1),
                };
                assert!(authorize(&server, Some(&other)).is_err());
                assert!(authorize(&server, Some(&Service { operator: None })).is_err());
            }
        }
        send(&mut client, &Command::Status).await?;
        let request: Command = receive(&mut server, 4096, Duration::from_secs(1)).await?;
        assert!(matches!(request, Command::Status));
        client.write_u32(4097).await?;
        assert!(
            receive::<Command>(&mut server, 4096, Duration::from_secs(1))
                .await
                .err()
                .unwrap()
                .to_string()
                .contains("过大")
        );
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn protects_unrelated_files_and_recovers_stale_sockets() -> Result<()> {
        use std::{fs, os::unix::fs::PermissionsExt};
        let dir = tempfile::tempdir()?;
        let socket = socket_path(Some(dir.path()));
        fs::write(&socket, b"keep")?;
        assert!(listen(dir.path(), None).is_err());
        assert_eq!(fs::read(&socket)?, b"keep");
        fs::remove_file(&socket)?;
        drop(std::os::unix::net::UnixListener::bind(&socket)?);
        let listener = listen(dir.path(), None)?;
        assert_eq!(socket.metadata()?.permissions().mode() & 0o777, 0o600);
        drop(listener);
        assert!(!socket.exists());
        Ok(())
    }
}
