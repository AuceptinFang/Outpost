#!/bin/sh
# POSIX sh. Download and verify as the caller, elevate only for installation.
set -eu

fail() { printf '%s\n' "$*" >&2; exit 1; }
fetch() {
  curl --proto '=https' --proto-redir '=https' -fsSL --retry 2 --connect-timeout 15 -o "$2" "$1"
}

main() {
  version=v0.1.0
  base="https://github.com/AuceptinFang/Outpost/releases/download/$version"
  server=${1:-}
  case "$server" in
    https://?*|http://localhost:*|http://127.0.0.1:*|--check) ;;
    *) fail '用法: sh install.sh https://控制台地址  或  sh install.sh --check' ;;
  esac
  case "$(uname -s)" in
    Darwin) os=macos; service=/Library/LaunchDaemons/org.outpost.outpostd.plist ;;
    Linux) os=linux; service=/etc/systemd/system/outpostd.service ;;
    *) fail '仅支持 Linux 和 macOS。Windows 请用 PowerShell 安装。' ;;
  esac
  case "$(uname -m)" in
    x86_64|amd64) arch=x86_64 ;;
    arm64|aarch64) arch=arm64 ;;
    *) fail '仅提供 x86_64 和 ARM64 安装包。' ;;
  esac
  unset OUTPOST_CLIENT_DIR
  prefix=/opt/outpost
  link=/usr/local/bin/outpost-client
  if [ "$server" != --check ]; then
    [ "$(id -u)" != 0 ] || fail '请以普通用户执行安装命令，安装时会按需调用 sudo。'
    if [ -e "$service" ]; then
      [ -x "$prefix/outpost-client" ] || fail '检测到已有系统服务，请用原客户端管理或卸载后重装。'
      printf '已安装，沿用现有版本。\n'
      "$prefix/outpost-client" --version
      "$prefix/outpost-client" up --server "$server"
      return
    fi
    if [ "$os" = linux ]; then
      [ -d /run/systemd/system ] || fail 'Linux 需要 systemd。'
      [ -c /dev/net/tun ] || fail '未找到 /dev/net/tun。'
      command -v ip >/dev/null || fail '请先安装 iproute2。'
    fi
    command -v sudo >/dev/null || fail '需要 sudo 安装系统服务。'
    [ ! -L /opt ] && [ ! -L "$prefix" ] || fail '安装目录不能为符号链接。'
    if [ -e "$link" ] || [ -L "$link" ]; then
      [ "$(readlink "$link" || true)" = "$prefix/outpost-client" ] || fail "$link 已存在，未覆盖。"
    fi
  fi

  file="outpost-$os-$arch.tar.gz"
  tmp=$(mktemp -d)
  trap 'rm -r -- "$tmp"' EXIT
  trap 'exit 1' HUP INT TERM
  printf '下载 Outpost %s (%s / %s)\n' "$version" "$os" "$arch"
  fetch "$base/SHA256SUMS" "$tmp/SHA256SUMS"
  fetch "$base/$file" "$tmp/package"
  expected=$(awk -v f="$file" '$2==f {print $1}' "$tmp/SHA256SUMS")
  [ "${#expected}" = 64 ] || fail '安装包校验值缺失或重复。'
  if command -v sha256sum >/dev/null; then
    digest=$(sha256sum "$tmp/package")
  else
    digest=$(shasum -a 256 "$tmp/package")
  fi
  [ "${digest%% *}" = "$expected" ] || fail 'SHA-256 校验失败，安装已取消。'
  tar -xzf "$tmp/package" -C "$tmp" outpost-client outpostd
  for name in outpost-client outpostd; do
    [ -f "$tmp/$name" ] && [ ! -L "$tmp/$name" ] && [ -x "$tmp/$name" ] || fail "无效文件 $name"
  done
  "$tmp/outpost-client" --version
  if [ "$server" = --check ]; then
    printf 'SHA-256 校验通过，未安装。\n'
    return
  fi

  sudo -v
  sudo /usr/bin/install -d -o root -m 755 "$prefix"
  sudo /usr/bin/install -o root -m 755 "$tmp/outpost-client" "$tmp/outpostd" "$prefix/"
  if [ ! -d /usr/local/bin ]; then sudo mkdir -p /usr/local/bin; fi
  if [ ! -L "$link" ]; then sudo ln -s "$prefix/outpost-client" "$link"; fi
  sudo "$prefix/outpost-client" install
  printf '使用 outpost-client status 查看状态。\n'
  attempts=0
  until "$prefix/outpost-client" status --json >/dev/null 2>&1; do
    attempts=$((attempts + 1))
    [ "$attempts" -lt 10 ] || fail '服务尚未就绪，请检查 outpost-client status 后重试。'
    sleep 1
  done
  "$prefix/outpost-client" up --server "$server"
}

# Keep the invocation last so a truncated download cannot run a partial installer.
main "$@"
