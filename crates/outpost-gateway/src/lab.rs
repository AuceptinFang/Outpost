//! Attach guards exclusively to the experiment interface, before it goes up.
//! The OS owns IPv4 forwarding. Never alter host-wide settings or firewall policy.
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};

const LINK: &str = "oplab0";
const TABLE: &str = "outpost_m1";
const MAC: &str = "192.0.2.11";
const ARCH: &str = "192.0.2.12";
const VM: &str = "192.0.2.1";
const TAG: &str = "outpost-m1-";

pub fn run(args: &[String]) -> io::Result<()> {
    match args {
        [op, private, mac, arch] if op == "up" => up(private, mac, arch),
        [op] if op == "down" => down(),
        _ => Err(io::Error::other(
            "usage: outpost-gateway up PRIVATE_KEY_FILE MAC_PUBLIC_KEY ARCH_PUBLIC_KEY | down",
        )),
    }
}

pub(crate) fn exec(tool: &str, args: &[&str], input: Option<&str>) -> io::Result<String> {
    let mut child = Command::new(tool)
        .args(args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| io::Error::other(format!("cannot start {tool}: {e}")))?;
    let written = if let Some(text) = input {
        child.stdin.take().unwrap().write_all(text.as_bytes())
    } else {
        Ok(())
    };
    let out = child.wait_with_output()?;
    if !out.status.success() {
        // wg can echo its key input in diagnostics.
        let detail = if tool == "wg" {
            String::new()
        } else {
            String::from_utf8_lossy(&out.stderr).into_owned()
        };
        return Err(io::Error::other(format!(
            "{tool} {} failed ({}): {detail}",
            args[0], out.status
        )));
    }
    written?;
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

fn ip(args: &[&str]) -> io::Result<String> {
    exec("ip", args, None)
}

fn rules(owner: &str) -> String {
    // Atomic create, never merge rules into a pre-existing table.
    let mut batch = format!("create table netdev {TABLE} {{ comment \"{owner}\"; }}\n");
    for hook in ["ingress", "egress"] {
        batch.push_str(&format!(
            "add chain netdev {TABLE} {hook}_lab {{ type filter hook {hook} device \"{LINK}\" priority 0; policy drop; }}\n"
        ));
        for (src, dst) in [(MAC, ARCH), (ARCH, MAC)] {
            batch.push_str(&format!(
                "add rule netdev {TABLE} {hook}_lab ip saddr {src} ip daddr {dst} counter accept\n"
            ));
        }
    }
    batch
}

fn valid_key(key: &str) -> bool {
    key.len() == 44
        && key.ends_with('=')
        && key.as_bytes()[..43]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
        && !key.starts_with(&"A".repeat(43))
}

fn key_check(path: &str, mac: &str, arch: &str) -> io::Result<()> {
    if !valid_key(mac) || !valid_key(arch) || mac == arch {
        return Err(io::Error::other(
            "expected two distinct WireGuard public keys",
        ));
    }
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.permissions().mode() & 0o077 != 0 {
        return Err(io::Error::other(
            "private key must be a regular file accessible only to its owner",
        ));
    }
    let public = Command::new("wg")
        .arg("pubkey")
        .stdin(File::open(path)?)
        .stderr(Stdio::null())
        .output()?;
    let output = String::from_utf8_lossy(&public.stdout);
    if !public.status.success() || !valid_key(output.trim()) || [mac, arch].contains(&output.trim())
    {
        return Err(io::Error::other("invalid or duplicated gateway identity"));
    }
    Ok(())
}

fn up(path: &str, mac: &str, arch: &str) -> io::Result<()> {
    key_check(path, mac, arch)?;
    if fs::read_to_string("/proc/sys/net/ipv4/ip_forward")?.trim() != "1" {
        return Err(io::Error::other("host IPv4 forwarding is not enabled"));
    }
    for addr in [VM, MAC, ARCH] {
        if !ip(&[
            "-4",
            "route",
            "show",
            "table",
            "all",
            "exact",
            &format!("{addr}/32"),
        ])?
        .is_empty()
        {
            return Err(io::Error::other(format!(
                "address or host route already exists: {addr}"
            )));
        }
    }
    let owner = format!(
        "{TAG}{}",
        fs::read_to_string("/proc/sys/kernel/random/uuid")?.trim()
    );
    // Exclusive creation: a collision must never trigger deletion of an existing link.
    ip(&["link", "add", "dev", LINK, "type", "wireguard"])?;
    let mut table_created = false;
    let setup = (|| {
        ip(&["link", "set", "dev", LINK, "alias", &owner])?;
        exec("nft", &["-f", "-"], Some(&rules(&owner)))?;
        table_created = true;
        ip(&["address", "add", &format!("{VM}/32"), "dev", LINK])?;
        ip(&["link", "set", "dev", LINK, "up"])?;
        for dst in [MAC, ARCH] {
            ip(&["route", "add", &format!("{dst}/32"), "dev", LINK])?;
        }
        for (src, dst) in [(MAC, ARCH), (ARCH, MAC)] {
            let route = ip(&["-4", "route", "get", dst, "from", src, "iif", LINK])?;
            if !route
                .split_ascii_whitespace()
                .collect::<Vec<_>>()
                .windows(2)
                .any(|words| words == ["dev", LINK])
            {
                return Err(io::Error::other("unexpected forwarding route"));
            }
        }
        // Admit the peers only after verifying both routes.
        exec(
            "wg",
            &[
                "set",
                LINK,
                "listen-port",
                "51820",
                "private-key",
                path,
                "peer",
                mac,
                "allowed-ips",
                &format!("{MAC}/32"),
                "peer",
                arch,
                "allowed-ips",
                &format!("{ARCH}/32"),
            ],
            None,
        )?;
        Ok(())
    })();
    if let Err(error) = setup {
        let cleanup = if table_created {
            down()
        } else {
            ip(&["link", "delete", "dev", LINK]).map(|_| ())
        };
        return match cleanup {
            Ok(()) => Err(error),
            Err(other) => Err(io::Error::other(format!(
                "{error}; cleanup failed: {other}"
            ))),
        };
    }
    println!("{LINK} up: {MAC} <-> {ARCH}, UDP 51820");
    Ok(())
}

fn owned(owner: &str, table: &str) -> bool {
    let Some(id) = owner.strip_prefix(TAG) else {
        return false;
    };
    id.len() == 36
        && id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
        && table.contains(&format!("comment \"{owner}\""))
}

fn down() -> io::Result<()> {
    let owner = fs::read_to_string(format!("/sys/class/net/{LINK}/ifalias"))?;
    let table = exec("nft", &["list", "table", "netdev", TABLE], None)?;
    if !owned(owner.trim(), &table) {
        return Err(io::Error::other(
            "refusing cleanup: link/table ownership mismatch",
        ));
    }
    ip(&["link", "set", "dev", LINK, "down"])?;
    exec("nft", &["delete", "table", "netdev", TABLE], None)?;
    ip(&["link", "delete", "dev", LINK])?;
    println!("{LINK} removed");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_is_local_to_the_lab_and_accepts_exactly_the_two_directions() {
        let batch = rules("test");
        assert!(batch.starts_with("create table netdev outpost_m1 "));
        assert_eq!(
            batch
                .matches("device \"oplab0\" priority 0; policy drop;")
                .count(),
            2
        );
        assert_eq!(batch.matches("counter accept").count(), 4);
        for (src, dst) in [(MAC, ARCH), (ARCH, MAC)] {
            assert_eq!(
                batch
                    .matches(&format!("ip saddr {src} ip daddr {dst} counter accept"))
                    .count(),
                2
            );
        }
        assert!(!batch.contains("flush"));
        assert!(!batch.split_ascii_whitespace().any(|word| word == VM));
    }

    #[test]
    fn refuses_similar_or_incomplete_ownership_tags() {
        let owner = "outpost-m1-66f2739f-07ac-4c53-baf5-abe4403e0665";
        let table = format!("comment \"{owner}\"");
        assert!(owned(owner, &table));
        assert!(!owned("", &table));
        assert!(!owned(TAG, &table));
        assert!(!owned(owner, "comment \"unrelated\""));
    }

    #[test]
    fn malformed_keys_never_start_setup() {
        assert!(key_check("/not-used", "bad", "bad").is_err());
        assert!(!valid_key(&format!("{}=", "A".repeat(43))));
        let key = format!("{}=", "B".repeat(43));
        assert!(valid_key(&key));
        assert!(key_check("/not-used", &key, &key).is_err());
    }
}
