//! Shared CLI commands and device state. The system service owns its own identity.
pub mod ipc;
pub mod service;
pub mod tunnel;
pub mod update;
use anyhow::{Context, Result, ensure};
use directories::ProjectDirs;
use outpost_protocol::device::DeviceConfig;
use serde::{Deserialize, Serialize};
use std::{
    env, fs,
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Command {
    Up {
        server: Option<String>,
        name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        grant: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        verifier: Option<String>,
    },
    Status,
    Sync,
    Down,
    Logout,
    Stop,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelStatus {
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handshake_age_seconds: Option<u64>,
    #[serde(default)]
    pub tx_packets: u64,
    #[serde(default)]
    pub rx_packets: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub struct Status {
    pub system_service: bool,
    #[serde(default)]
    pub policy_watch: bool,
    pub state: String,
    pub server: Option<String>,
    pub name: Option<String>,
    pub public_key: Option<String>,
    pub pairing_code: Option<String>,
    pub expires_at: Option<i64>,
    pub config: Option<DeviceConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel: Option<TunnelStatus>,
    pub last_sync: Option<i64>,
    pub error: Option<String>,
}

pub fn directory(system: bool) -> Result<PathBuf> {
    let dir = if system {
        #[cfg(target_os = "linux")]
        let path = PathBuf::from("/var/lib/outpostd/client");
        #[cfg(target_os = "macos")]
        let path = PathBuf::from("/var/db/outpostd");
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let path = ProjectDirs::from("", "Outpost", "OutpostService")
            .context("找不到系统服务数据目录")?
            .data_local_dir()
            .to_owned();
        path
    } else if let Some(dir) = env::var_os("OUTPOST_CLIENT_DIR") {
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
        use std::os::unix::fs::MetadataExt;
        ensure!(
            info.uid() == rustix::process::geteuid().as_raw() && info.mode() & 0o077 == 0,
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
