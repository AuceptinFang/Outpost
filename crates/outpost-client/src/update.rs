//! `outpost-client update`. The latest GitHub release is authoritative: a newer
//! version replaces the installed programs only after its archive matches the
//! release's SHA-256 manifest and the new client reports the release version.
use crate::service;
use anyhow::{Context, Result, bail, ensure};
use reqwest::{Client, Url, redirect};
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    process,
    time::Duration,
};

pub const RELEASES: &str = "https://github.com/AuceptinFang/Outpost/releases";
const BINARIES: [&str; 2] = ["outpost-client", "outpostd"];
const MAX_MANIFEST: usize = 64 << 10;
const MAX_PACKAGE: usize = 128 << 20;
const MAX_BINARY: u64 = 96 << 20;

type Version = (u64, u64, u64);

fn version(raw: &str) -> Option<Version> {
    let mut parts = raw.split('.').map(|p| {
        (!p.is_empty() && p.len() <= 9 && p.bytes().all(|b| b.is_ascii_digit()))
            .then(|| p.parse().ok())
            .flatten()
    });
    let v = (parts.next()??, parts.next()??, parts.next()??);
    parts.next().is_none().then_some(v)
}

fn current() -> Version {
    version(env!("CARGO_PKG_VERSION")).expect("package version is X.Y.Z")
}

/// The release archive built for this platform by the Clients workflow.
fn package() -> Result<&'static str> {
    Ok(match (env::consts::OS, env::consts::ARCH) {
        ("linux", "x86_64") => "outpost-linux-x86_64.tar.gz",
        ("linux", "aarch64") => "outpost-linux-arm64.tar.gz",
        ("macos", "x86_64") => "outpost-macos-x86_64.tar.gz",
        ("macos", "aarch64") => "outpost-macos-arm64.tar.gz",
        ("windows", "x86_64") => "outpost-windows-x86_64.zip",
        (os, arch) => bail!("没有 {os} / {arch} 的发行包"),
    })
}

// Release pages stay in this repository. Downloads redirect to GitHub's
// signed asset URLs, whose query parameters must be preserved.
fn allowed(url: &Url) -> bool {
    url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && url.port().is_none()
        && (url
            .as_str()
            .strip_prefix(RELEASES)
            .is_some_and(|path| path.starts_with('/'))
            || matches!(
                url.host_str(),
                Some("release-assets.githubusercontent.com" | "objects.githubusercontent.com")
            ))
}

fn client() -> Result<Client> {
    Ok(Client::builder()
        .https_only(true)
        .user_agent(concat!("outpost-client/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(600))
        .redirect(redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= 5 {
                attempt.error("重定向次数过多")
            } else if allowed(attempt.url()) {
                attempt.follow()
            } else {
                attempt.error("拒绝重定向到非 GitHub 发行地址")
            }
        }))
        .build()?)
}

struct Release {
    tag: String,
    version: Version,
}

// /releases/latest redirects to the newest published release, skipping drafts
// and pre-releases, without the REST API's per-address rate limit.
async fn latest(http: &Client) -> Result<Release> {
    let response = http
        .head(format!("{RELEASES}/latest"))
        .send()
        .await
        .context("无法连接 GitHub，未检查更新")?
        .error_for_status()?;
    ensure!(response.status().is_success(), "GitHub 发行页响应异常");
    let tag = response
        .url()
        .as_str()
        .strip_prefix(&format!("{RELEASES}/tag/"))
        .context("GitHub 上还没有发行版")?;
    let version = tag
        .strip_prefix('v')
        .and_then(version)
        .with_context(|| format!("发行版标签无效：{tag}"))?;
    Ok(Release {
        tag: tag.to_owned(),
        version,
    })
}

async fn fetch(http: &Client, url: &str, max: usize) -> Result<Vec<u8>> {
    let mut response = http
        .get(url)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .with_context(|| format!("下载 {url} 失败"))?;
    ensure!(response.status().is_success(), "下载 {url} 失败");
    ensure!(
        response.content_length().is_none_or(|n| n <= max as u64),
        "{url} 过大"
    );
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(chunk.len() <= max - body.len(), "{url} 过大");
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn digest(manifest: &[u8], file: &str) -> Result<[u8; 32]> {
    let text = std::str::from_utf8(manifest).context("校验清单格式不正确")?;
    let mut found = text
        .lines()
        .filter_map(|line| line.split_once("  "))
        .filter(|(_, name)| *name == file);
    let (hex, _) = found
        .next()
        .with_context(|| format!("校验清单里没有 {file}"))?;
    ensure!(found.next().is_none(), "校验清单里 {file} 重复");
    let mut out = [0; 32];
    ensure!(hex.len() == 64, "{file} 的校验值格式不正确");
    for (byte, pair) in out.iter_mut().zip(hex.as_bytes().chunks(2)) {
        let pair = std::str::from_utf8(pair)?;
        *byte = u8::from_str_radix(pair, 16).context("校验值格式不正确")?;
    }
    Ok(out)
}

/// Exactly the two programs, as regular files, in the platform's archive format.
fn unpack(archive: &[u8]) -> Result<[Vec<u8>; 2]> {
    let mut found: [Option<Vec<u8>>; 2] = [None, None];
    let mut take = |name: &str, regular: bool, size: u64, data: &mut dyn Read| -> Result<()> {
        let i = BINARIES
            .iter()
            .position(|b| name == format!("{b}{}", env::consts::EXE_SUFFIX))
            .with_context(|| format!("安装包里有未知文件 {name}"))?;
        ensure!(regular && size <= MAX_BINARY, "安装包里的 {name} 无效");
        ensure!(found[i].is_none(), "安装包里 {name} 重复");
        let mut bytes = Vec::new();
        data.take(MAX_BINARY + 1).read_to_end(&mut bytes)?;
        ensure!(
            !bytes.is_empty() && bytes.len() as u64 == size,
            "安装包里的 {name} 无效"
        );
        found[i] = Some(bytes);
        Ok(())
    };
    #[cfg(unix)]
    {
        let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(archive));
        for entry in tar.entries()? {
            let mut entry = entry?;
            let name = entry.path()?.to_str().context("文件名无效")?.to_owned();
            let regular = entry.header().entry_type().is_file();
            let size = entry.size();
            take(&name, regular, size, &mut entry)?;
        }
    }
    #[cfg(windows)]
    {
        let mut zip = zip::ZipArchive::new(std::io::Cursor::new(archive))?;
        for i in 0..zip.len() {
            let mut file = zip.by_index(i)?;
            let name = file.name()?.into_owned();
            let (regular, size) = (file.is_file(), file.size());
            take(&name, regular, size, &mut file)?;
        }
    }
    let [client, daemon] = found;
    Ok([
        client.context("安装包缺少 outpost-client")?,
        daemon.context("安装包缺少 outpostd")?,
    ])
}

fn installed(dir: &Path, name: &str) -> PathBuf {
    dir.join(format!("{name}{}", env::consts::EXE_SUFFIX))
}

fn stage(dir: &Path, programs: [Vec<u8>; 2], version: &str) -> Result<tempfile::TempDir> {
    let stage = tempfile::Builder::new()
        .prefix(".outpost-update-")
        .tempdir_in(dir)?;
    for (name, data) in BINARIES.into_iter().zip(programs) {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o755);
        let mut file = options.open(installed(stage.path(), name))?;
        file.write_all(&data)?;
        file.sync_all()?;
    }
    let out = process::Command::new(installed(stage.path(), BINARIES[0]))
        .arg("--version")
        .output()
        .context("新版本无法运行")?;
    ensure!(
        out.status.success()
            && String::from_utf8_lossy(&out.stdout).trim() == format!("outpost-client {version}"),
        "新版本自检失败，未更新"
    );
    Ok(stage)
}

// Keep both backups until the service is running again. On Unix hard links
// preserve atomic replacement. Windows allows moving the running CLI aside.
fn activate(
    dir: &Path,
    stage: tempfile::TempDir,
    mut stop: impl FnMut() -> Result<bool>,
    mut start: impl FnMut() -> Result<()>,
) -> Result<()> {
    let paths = BINARIES.map(|name| {
        (
            installed(stage.path(), name),
            installed(dir, name),
            stage.path().join(format!("{name}.old")),
        )
    });
    let mut saved = 0;
    let was_running = stop().context("无法停止 outpostd，未替换程序")?;
    let mut starting = false;
    let result = (|| -> Result<()> {
        for (new, target, backup) in &paths {
            #[cfg(unix)]
            fs::hard_link(target, backup)?;
            #[cfg(windows)]
            fs::rename(target, backup)?;
            saved += 1;
            fs::rename(new, target).with_context(|| format!("无法替换 {}", target.display()))?;
        }
        if was_running {
            starting = true;
            start().context("新版 outpostd 启动失败")?;
        }
        Ok(())
    })();
    if let Err(error) = result {
        let recovery = (|| -> Result<()> {
            if starting {
                stop().context("无法确认新版 outpostd 已停止")?;
            }
            let mut failures = Vec::new();
            for (_, target, backup) in paths[..saved].iter().rev() {
                if let Err(e) = fs::rename(backup, target) {
                    failures.push(format!("{}: {e}", target.display()));
                }
            }
            ensure!(failures.is_empty(), "{}", failures.join("，"));
            Ok(())
        })();
        if let Err(cause) = recovery {
            let kept = stage.keep();
            bail!(
                "{error:#}。回滚失败，已保留备份于 {}：{cause:#}",
                kept.display()
            );
        }
        if was_running {
            start().with_context(|| format!("{error:#}。已恢复文件，但原服务启动失败"))?;
        }
        return Err(error.context("更新失败，已恢复原版本"));
    }
    // The running Windows client may stay mapped until this process exits.
    #[cfg(windows)]
    if let Err(e) = fs::rename(&paths[0].2, paths[0].1.with_extension("old.exe")) {
        eprintln!(
            "更新已生效，但旧客户端可能需要手动清理 {}：{e}",
            paths[0].2.display()
        );
    }
    Ok(())
}

#[cfg(unix)]
fn run_tool(program: &str, args: &[&str]) -> Result<()> {
    let status = process::Command::new(program)
        .args(args)
        .status()
        .with_context(|| format!("无法运行 {program}"))?;
    ensure!(status.success(), "{program} {} 失败", args.join(" "));
    Ok(())
}

#[cfg(unix)]
fn restart() -> Result<()> {
    #[cfg(target_os = "linux")]
    run_tool("systemctl", &["try-restart", "outpostd.service"])?;
    #[cfg(target_os = "macos")]
    run_tool(
        "/bin/launchctl",
        &["kickstart", "-k", &format!("system/{}", service::NAME)],
    )?;
    Ok(())
}

#[cfg(windows)]
use windows_service::service::{Service, ServiceState};

#[cfg(windows)]
fn wait_for(svc: &Service, expected: ServiceState) -> Result<()> {
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        let status = svc.query_status()?;
        if status.current_state == expected {
            return Ok(());
        }
        ensure!(
            expected != ServiceState::Running || status.current_state != ServiceState::Stopped,
            "outpostd 启动后退出，退出码 {:?}",
            status.exit_code
        );
        ensure!(
            std::time::Instant::now() < deadline,
            "等待 outpostd 进入 {expected:?} 超时，当前状态 {:?}",
            status.current_state
        );
        std::thread::sleep(Duration::from_millis(250));
    }
}

#[cfg(windows)]
fn stop_service(svc: &Service) -> Result<bool> {
    match svc.query_status()?.current_state {
        ServiceState::Stopped => return Ok(false),
        ServiceState::StopPending => {
            wait_for(svc, ServiceState::Stopped)?;
            return Ok(false);
        }
        ServiceState::StartPending => wait_for(svc, ServiceState::Running)?,
        ServiceState::Running => (),
        state => bail!("outpostd 当前状态 {state:?}，无法安全更新"),
    }
    svc.stop()?;
    wait_for(svc, ServiceState::Stopped)?;
    Ok(true)
}

#[cfg(windows)]
const UPDATE_HINT: &str = "请在管理员 PowerShell 中运行 outpost-client update";
#[cfg(unix)]
const UPDATE_HINT: &str = "请运行 sudo outpost-client update";

struct Installation {
    dir: PathBuf,
    _lock: fs::File,
    #[cfg(windows)]
    svc: Service,
}

impl Installation {
    fn open() -> Result<Self> {
        #[cfg(unix)]
        ensure!(
            rustix::process::geteuid().is_root(),
            "更新需要管理员权限，{UPDATE_HINT}"
        );
        #[cfg(windows)]
        let svc = {
            use windows_service::{
                service::ServiceAccess,
                service_manager::{ServiceManager, ServiceManagerAccess},
            };
            // Probe administrative SCM access before making any network request.
            // No service is created or changed by opening these handles.
            let manager = ServiceManager::local_computer(
                None::<&str>,
                ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
            )
            .with_context(|| format!("更新需要管理员权限，{UPDATE_HINT}"))?;
            manager
                .open_service(
                    service::NAME,
                    ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::START,
                )
                .context("无法管理 outpostd，请确认已安装系统服务")?
        };
        #[cfg(unix)]
        ensure!(service::installed()?, "只能更新以系统服务安装的客户端");
        let dir = service::program_dir()?;
        let lock = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join(".outpost-update.lock"))
            .context("无法写入安装目录")?;
        lock.try_lock()
            .context("无法锁定安装目录，请确认没有其他更新在运行")?;
        #[cfg(windows)]
        {
            let old = installed(&dir, BINARIES[0]).with_extension("old.exe");
            if old.try_exists()? {
                fs::remove_file(old).context("无法清理上次更新的旧客户端")?;
            }
        }
        Ok(Self {
            dir,
            _lock: lock,
            #[cfg(windows)]
            svc,
        })
    }

    fn apply(&self, programs: [Vec<u8>; 2], version: &str) -> Result<()> {
        let stage = stage(&self.dir, programs, version)?;
        #[cfg(unix)]
        return activate(&self.dir, stage, || Ok(true), restart);
        #[cfg(windows)]
        activate(
            &self.dir,
            stage,
            || stop_service(&self.svc),
            || {
                self.svc.start::<&std::ffi::OsStr>(&[])?;
                wait_for(&self.svc, ServiceState::Running)
            },
        )
    }
}

/// `outpost-client update [--check]`: the only path that changes the installed programs.
pub async fn run(check: bool) -> Result<()> {
    let installation = (!check).then(Installation::open).transpose()?;
    let http = client()?;
    let release = latest(&http).await?;
    let now = env!("CARGO_PKG_VERSION");
    if release.version <= current() {
        println!("已是最新版本 {now}。");
        return Ok(());
    }
    let next = &release.tag[1..];
    let Some(installation) = installation else {
        println!("有新版本：{now} → {next}。{UPDATE_HINT}。");
        return Ok(());
    };
    let file = package()?;
    let download = format!("{RELEASES}/download/{}", release.tag);
    let manifest = fetch(&http, &format!("{download}/SHA256SUMS"), MAX_MANIFEST).await?;
    let expected = digest(&manifest, file)?;
    let archive = fetch(&http, &format!("{download}/{file}"), MAX_PACKAGE).await?;
    ensure!(
        Sha256::digest(&archive).as_slice() == expected,
        "SHA-256 校验失败，未更新"
    );
    installation.apply(unpack(&archive)?, next)?;
    println!("已从 {now} 更新到 {next}。");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_compare_numerically() {
        assert!(version("0.10.0") > version("0.9.9"));
        assert_eq!(version("1.2.3"), Some((1, 2, 3)));
        for bad in ["1.2", "1.2.3.4", "v1.2.3", "1.2.x", "1..3", "1.2.-3", ""] {
            assert_eq!(version(bad), None, "{bad}");
        }
        assert_eq!(current(), version(env!("CARGO_PKG_VERSION")).unwrap());
    }

    #[test]
    fn manifest_needs_exactly_one_entry() {
        let hash = "ab".repeat(32);
        let good = format!("{hash}  a.tar.gz\n{}  b.zip\n", "00".repeat(32));
        assert_eq!(digest(good.as_bytes(), "a.tar.gz").unwrap(), [0xab; 32]);
        assert!(digest(good.as_bytes(), "c.tar.gz").is_err());
        assert!(digest(format!("{good}{hash}  a.tar.gz\n").as_bytes(), "a.tar.gz").is_err());
        assert!(digest(b"abc  a.tar.gz\n", "a.tar.gz").is_err());
        assert!(
            digest(
                format!("{}  a.tar.gz", "zz".repeat(32)).as_bytes(),
                "a.tar.gz"
            )
            .is_err()
        );
    }

    #[test]
    fn redirects_require_https_and_trusted_release_hosts() {
        for (url, ok) in [
            (
                "https://github.com/AuceptinFang/Outpost/releases/tag/v0.1.0",
                true,
            ),
            (
                "https://release-assets.githubusercontent.com/file?sig=abc",
                true,
            ),
            ("https://objects.githubusercontent.com/file", true),
            ("http://127.0.0.1:9/releases", false),
            ("http://localhost/releases", false),
            ("http://[::1]/releases", false),
            ("https://example.com/releases", false),
            ("https://github.com/other/repo/releases/latest", false),
            (
                "https://github.com/AuceptinFang/Outpost/releases-fake/",
                false,
            ),
            (
                "https://release-assets.githubusercontent.com.example.com/file",
                false,
            ),
            (
                "https://user@release-assets.githubusercontent.com/file",
                false,
            ),
            ("https://objects.githubusercontent.com:8443/file", false),
            ("http://github.com/o/r/releases", false),
            ("file:///etc/passwd", false),
        ] {
            assert_eq!(allowed(&Url::parse(url).unwrap()), ok, "{url}");
        }
    }

    #[cfg(unix)]
    fn tarball(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::fast(),
        ));
        for (name, data) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder.append_data(&mut header, name, *data).unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn archive_must_hold_exactly_the_two_programs() {
        let ok = tarball(&[("outpost-client", b"c"), ("outpostd", b"d")]);
        assert_eq!(unpack(&ok).unwrap(), [b"c".to_vec(), b"d".to_vec()]);
        for bad in [
            tarball(&[("outpost-client", b"c")]),
            tarball(&[("outpost-client", b"c"), ("outpostd", b"d"), ("x", b"x")]),
            tarball(&[("outpost-client", b"c"), ("outpost-client", b"c")]),
            {
                let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(
                    Vec::new(),
                    flate2::Compression::fast(),
                ));
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::Symlink);
                header.set_size(0);
                builder
                    .append_link(&mut header, "outpost-client", "/bin/sh")
                    .unwrap();
                let mut header = tar::Header::new_gnu();
                header.set_size(1);
                header.set_mode(0o755);
                header.set_cksum();
                builder
                    .append_data(&mut header, "outpostd", &b"d"[..])
                    .unwrap();
                builder.into_inner().unwrap().finish().unwrap()
            },
            tarball(&[("outpost-client", b""), ("outpostd", b"d")]),
        ] {
            assert!(unpack(&bad).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn failed_self_check_keeps_installed_programs() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let script = |v: &str| format!("#!/bin/sh\necho outpost-client {v}\n").into_bytes();
        fs::write(installed(dir.path(), "outpost-client"), b"old client")?;
        fs::write(installed(dir.path(), "outpostd"), b"old daemon")?;
        let err = stage(dir.path(), [script("9.9.8"), b"new".to_vec()], "9.9.9");
        assert!(err.is_err());
        assert_eq!(fs::read(installed(dir.path(), "outpostd"))?, b"old daemon");
        assert_eq!(fs::read_dir(dir.path())?.count(), 2);
        let files = stage(dir.path(), [script("9.9.9"), b"new".to_vec()], "9.9.9")?;
        activate(dir.path(), files, || Ok(true), || Ok(()))?;
        assert_eq!(fs::read(installed(dir.path(), "outpostd"))?, b"new");
        assert_eq!(fs::read_dir(dir.path())?.count(), 2);
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn windows_zip_has_exactly_the_installed_names() -> Result<()> {
        use zip::{ZipWriter, write::SimpleFileOptions};
        let archive = |daemon: &str| -> Result<Vec<u8>> {
            let mut zip = ZipWriter::new(std::io::Cursor::new(Vec::new()));
            for (name, data) in [("outpost-client.exe", b"cli"), (daemon, b"svc")] {
                zip.start_file(name, SimpleFileOptions::default())?;
                zip.write_all(data)?;
            }
            Ok(zip.finish()?.into_inner())
        };
        assert_eq!(
            unpack(&archive("outpostd.exe")?)?,
            [b"cli".to_vec(), b"svc".to_vec()]
        );
        assert!(unpack(&archive("other.exe")?).is_err());
        assert!(!UPDATE_HINT.contains("sudo"));
        Ok(())
    }

    fn test_pair() -> Result<(tempfile::TempDir, tempfile::TempDir)> {
        let dir = tempfile::tempdir()?;
        let stage = tempfile::tempdir_in(dir.path())?;
        for name in BINARIES {
            fs::write(installed(dir.path(), name), format!("old {name}"))?;
            fs::write(installed(stage.path(), name), format!("new {name}"))?;
        }
        Ok((dir, stage))
    }

    fn check_pair(dir: &Path, version: &str) {
        for name in BINARIES {
            assert_eq!(
                fs::read_to_string(installed(dir, name)).unwrap(),
                format!("{version} {name}")
            );
        }
    }

    #[test]
    fn stop_failure_leaves_both_programs_untouched() -> Result<()> {
        let (dir, stage) = test_pair()?;
        let result = activate(
            dir.path(),
            stage,
            || bail!("timeout"),
            || panic!("must not start"),
        );
        assert!(result.is_err());
        check_pair(dir.path(), "old");
        Ok(())
    }

    #[test]
    fn second_replace_failure_restores_both_before_restart() -> Result<()> {
        let (dir, stage) = test_pair()?;
        fs::remove_file(installed(stage.path(), "outpostd"))?;
        let mut restarted = false;
        let result = activate(
            dir.path(),
            stage,
            || {
                check_pair(dir.path(), "old");
                Ok(true)
            },
            || {
                check_pair(dir.path(), "old");
                restarted = true;
                Ok(())
            },
        );
        assert!(result.is_err());
        assert!(restarted);
        check_pair(dir.path(), "old");
        Ok(())
    }

    #[test]
    fn failed_start_restores_files_and_restarts_previous_version() -> Result<()> {
        let (dir, stage) = test_pair()?;
        let mut stops = 0;
        let mut starts = 0;
        let result = activate(
            dir.path(),
            stage,
            || {
                stops += 1;
                Ok(true)
            },
            || {
                starts += 1;
                if starts == 1 {
                    check_pair(dir.path(), "new");
                    bail!("cannot start");
                }
                check_pair(dir.path(), "old");
                Ok(())
            },
        );
        assert!(result.is_err());
        assert_eq!((stops, starts), (2, 2));
        check_pair(dir.path(), "old");
        Ok(())
    }

    #[test]
    fn running_service_starts_only_after_both_files_are_installed() -> Result<()> {
        let (dir, stage) = test_pair()?;
        let mut restarted = false;
        activate(
            dir.path(),
            stage,
            || {
                check_pair(dir.path(), "old");
                Ok(true)
            },
            || {
                check_pair(dir.path(), "new");
                restarted = true;
                Ok(())
            },
        )?;
        assert!(restarted);
        check_pair(dir.path(), "new");
        Ok(())
    }

    #[test]
    fn stopped_service_stays_stopped() -> Result<()> {
        let (dir, stage) = test_pair()?;
        activate(dir.path(), stage, || Ok(false), || panic!("must not start"))?;
        check_pair(dir.path(), "new");
        Ok(())
    }

    #[test]
    fn failed_recovery_keeps_backups() -> Result<()> {
        let (dir, stage) = test_pair()?;
        let saved = stage.path().to_owned();
        let mut stops = 0;
        let result = activate(
            dir.path(),
            stage,
            || {
                stops += 1;
                ensure!(stops == 1, "cannot stop");
                Ok(true)
            },
            || bail!("cannot start"),
        );
        assert!(result.unwrap_err().to_string().contains("回滚失败"));
        for name in BINARIES {
            assert_eq!(
                fs::read_to_string(saved.join(format!("{name}.old")))?,
                format!("old {name}")
            );
        }
        Ok(())
    }
}
