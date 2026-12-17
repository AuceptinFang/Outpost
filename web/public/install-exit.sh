#!/bin/sh
# POSIX sh. Install or upgrade the Outpost exit on the console's server, as root.
# Package-owned files are replaced; /etc/outpost/gateway.env, drop-ins and the
# private key are kept.
set -eu

fail() { printf '%s\n' "$*" >&2; exit 1; }
fetch() {
  curl --proto '=https' --proto-redir '=https' -fsSL --retry 2 --connect-timeout 15 -o "$2" "$1"
}

main() {
  releases=https://github.com/AuceptinFang/Outpost/releases
  mode=${1:-install}
  case "$mode" in install|--check) ;; *) fail '用法: sh install-exit.sh  或  sh install-exit.sh --check' ;; esac
  [ "$(uname -s)" = Linux ] || fail '出口服务只支持 Linux。'
  case "$(uname -m)" in
    x86_64|amd64) arch=x86_64 ;;
    arm64|aarch64) arch=arm64 ;;
    *) fail '仅提供 x86_64 和 ARM64 安装包。' ;;
  esac
  lib=/usr/local/lib/outpost
  if [ "$mode" = install ]; then
    [ "$(id -u)" = 0 ] || fail '请用 root 运行：curl -fsSL <控制台地址>/install-exit.sh | sudo sh'
    [ -d /run/systemd/system ] || fail '需要 systemd。'
    [ -c /dev/net/tun ] || fail '未找到 /dev/net/tun。'
    command -v nft >/dev/null || fail '请先安装 nftables。'
    db=/var/lib/outpost/outpost.sqlite3
    if [ -f /etc/outpost/gateway.env ]; then
      custom=$(sed -n 's/^OUTPOST_GATEWAY_DB=//p' /etc/outpost/gateway.env | tail -n 1)
      db=${custom:-$db}
    fi
    [ -e "$db" ] || fail "未找到控制台数据库 $db。出口服务要装在控制台所在的服务器上；数据目录不同时，在 /etc/outpost/gateway.env 写 OUTPOST_GATEWAY_DB=<路径>。"
    [ ! -L "$lib" ] || fail "$lib 不能是符号链接。"
  fi

  # The latest published release, as the CI release workflow created it.
  latest=$(curl --proto '=https' --proto-redir '=https' -fsSIL --retry 2 --connect-timeout 15 \
    -o /dev/null -w '%{url_effective}' "$releases/latest") || fail '无法连接 GitHub，请检查网络后重试。'
  version=${latest#"$releases/tag/"}
  case "$version" in
    v[0-9]*.[0-9]*.[0-9]*) case "$version" in *[!v0-9.]*) fail '最新发行版标签无效。' ;; esac ;;
    *) fail 'GitHub 上还没有发行版。' ;;
  esac
  base="$releases/download/$version"
  file="outpost-gateway-linux-$arch.tar.gz"
  tmp=$(mktemp -d)
  trap 'rm -r -- "$tmp"' EXIT
  trap 'exit 1' HUP INT TERM
  printf '下载 Outpost 出口服务 %s (linux / %s)\n' "$version" "$arch"
  fetch "$base/SHA256SUMS" "$tmp/SHA256SUMS"
  fetch "$base/$file" "$tmp/package"
  expected=$(awk -v f="$file" '$2==f {print $1}' "$tmp/SHA256SUMS")
  [ "${#expected}" = 64 ] || fail '安装包校验值缺失或重复。'
  digest=$(sha256sum "$tmp/package")
  [ "${digest%% *}" = "$expected" ] || fail 'SHA-256 校验失败，安装已取消。'
  tar -xzf "$tmp/package" -C "$tmp" outpost-gateway outpost-gateway.service
  for name in outpost-gateway outpost-gateway.service; do
    [ -f "$tmp/$name" ] && [ ! -L "$tmp/$name" ] || fail "无效文件 $name"
  done
  [ -x "$tmp/outpost-gateway" ] || fail '无效文件 outpost-gateway'
  "$tmp/outpost-gateway" --version
  if [ "$mode" = --check ]; then
    printf 'SHA-256 校验通过，未安装。\n'
    return
  fi

  install -d -o root -m 755 "$lib"
  install -o root -m 755 "$tmp/outpost-gateway" "$lib/.outpost-gateway.new"
  mv -f "$lib/.outpost-gateway.new" "$lib/outpost-gateway"
  if [ ! -e /usr/local/bin/outpost-gateway ]; then
    install -d -m 755 /usr/local/bin
    ln -s "$lib/outpost-gateway" /usr/local/bin/outpost-gateway
  fi
  install -o root -m 644 "$tmp/outpost-gateway.service" /etc/systemd/system/outpost-gateway.service
  printf 'net.ipv4.ip_forward = 1\n' > /etc/sysctl.d/90-outpost-gateway.conf
  sysctl -q -w net.ipv4.ip_forward=1
  key=$(OUTPOST_GATEWAY_KEY=/etc/outpost/gateway.key "$lib/outpost-gateway" public-key)
  systemctl daemon-reload
  systemctl enable outpost-gateway.service >/dev/null 2>&1
  systemctl restart outpost-gateway.service
  attempts=0
  until systemctl is-active --quiet outpost-gateway.service; do
    attempts=$((attempts + 1))
    [ "$attempts" -lt 10 ] || fail '出口服务没有启动，请用 journalctl -u outpost-gateway 查看原因。'
    sleep 1
  done
  # A bad setting fails right after the process starts; give it a moment.
  sleep 2
  systemctl is-active --quiet outpost-gateway.service ||
    fail '出口服务启动后退出了，请用 journalctl -u outpost-gateway 查看原因。'
  printf '出口服务已启动。把下面的公钥填进控制台「设置 → 出口公钥」：\n%s\n' "$key"
}

# Keep the invocation last so a truncated download cannot run a partial installer.
main "$@"
