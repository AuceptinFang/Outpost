//! Per-user control channel shared by the CLI and outpostd.
use anyhow::{Context, Result, ensure};
use directories::ProjectDirs;
use outpost_protocol::device::DeviceConfig;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    env, fs,
    io::{Read, Write},
    net::{Ipv4Addr, TcpStream},
    path::{Path, PathBuf},
    time::Duration,
};
use tempfile::NamedTempFile;

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Command {
    Up {
        server: Option<String>,
        name: Option<String>,
    },
    Status,
    Sync,
    Down,
    Logout,
    Stop,
}

#[derive(Serialize, Deserialize)]
pub struct LocalRequest {
    pub auth: String,
    pub command: Command,
}

#[derive(Serialize, Deserialize)]
pub struct Channel {
    pub port: u16,
    pub auth: String,
}

#[derive(Serialize, Deserialize)]
pub struct Status {
    pub state: String,
    pub server: Option<String>,
    pub name: Option<String>,
    pub public_key: Option<String>,
    pub pairing_code: Option<String>,
    pub expires_at: Option<i64>,
    pub config: Option<DeviceConfig>,
    pub last_sync: Option<i64>,
    pub error: Option<String>,
}

pub fn directory() -> Result<PathBuf> {
    let dir = if let Some(dir) = env::var_os("OUTPOST_CLIENT_DIR") {
        PathBuf::from(dir)
    } else {
        ProjectDirs::from("", "Outpost", "OutpostClient")
            .context("找不到用户目录")?
            .data_local_dir()
            .to_owned()
    };
    ensure!(dir.is_absolute(), "OUTPOST_CLIENT_DIR 需要绝对路径");
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.recursive(true).create(&dir)?;
    let info = dir.symlink_metadata()?;
    ensure!(info.is_dir(), "不接受软链接状态目录");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            info.permissions().mode() & 0o077 == 0,
            "状态目录需要为当前用户私有 (0700)"
        );
    }
    Ok(dir)
}

pub fn save(dir: &Path, name: &str, value: &impl Serialize) -> Result<()> {
    let mut file = NamedTempFile::new_in(dir)?;
    serde_json::to_writer(&mut file, value)?;
    file.as_file().sync_all()?;
    file.persist(dir.join(name))?;
    Ok(())
}

pub fn send(stream: &mut TcpStream, value: &impl Serialize) -> Result<()> {
    let bytes = serde_json::to_vec(value)?;
    stream.write_all(&u32::try_from(bytes.len())?.to_be_bytes())?;
    stream.write_all(&bytes)?;
    Ok(())
}
pub fn receive<T: DeserializeOwned>(stream: &mut TcpStream, limit: usize) -> Result<T> {
    let mut prefix = [0; 4];
    stream.read_exact(&mut prefix)?;
    let size = u32::from_be_bytes(prefix) as usize;
    ensure!(size <= limit, "本机响应过大");
    let mut body = vec![0; size];
    stream.read_exact(&mut body)?;
    Ok(serde_json::from_slice(&body)?)
}

pub fn connect(dir: &Path) -> Result<(TcpStream, String)> {
    let c: Channel = serde_json::from_slice(&fs::read(dir.join("control.json"))?)?;
    let stream = TcpStream::connect_timeout(
        &(Ipv4Addr::LOCALHOST, c.port).into(),
        Duration::from_secs(1),
    )?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    stream.set_read_timeout(Some(Duration::from_secs(22)))?;
    Ok((stream, c.auth))
}
