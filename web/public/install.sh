#!/bin/sh
# POSIX sh. Download and verify as the caller, elevate only for installation.
set -eu

fail() { printf '%s\n' "$*" >&2; exit 1; }
fetch() {
  curl --proto '=https' --proto-redir '=https' -fsSL --retry 2 --connect-timeout 15 -o "$2" "$1"
}

# Print the latest release tag, as the CI release workflow created it.
latest_tag() {
  latest=$(curl --proto '=https' --proto-redir '=https' -fsSIL --retry 2 --connect-timeout 15 \
    -o /dev/null -w '%{url_effective}' "$releases/latest") || return 1
  tag=${latest#"$releases/tag/"}
  case "$tag" in
    v[0-9]*.[0-9]*.[0-9]*) case "$tag" in *[!v0-9.]*) return 1 ;; esac ;;
    *) return 1 ;;
  esac
  printf '%s\n' "$tag"
}

# The macOS menu bar companion, from its own archive so older clients can still
# update. Needs $base, $tmp/SHA256SUMS and $prefix. Failures never stop the install.
install_tray() {
  [ "$os" = macos ] || return 0
  tray="outpost-tray-$os-$arch.tar.gz"
  sum=$(awk -v f="$tray" '$2==f {print $1}' "$tmp/SHA256SUMS")
  [ "${#sum}" = 64 ] || return 0
  fetch "$base/$tray" "$tmp/tray.tar.gz" || return 1
  digest=$(shasum -a 256 "$tmp/tray.tar.gz") || return 1
  [ "${digest%% *}" = "$sum" ] || { printf '菜单栏程序 SHA-256 校验失败。\n' >&2; return 1; }
  tar -xzf "$tmp/tray.tar.gz" -C "$tmp" outpost-tray || return 1
  [ -f "$tmp/outpost-tray" ] && [ ! -L "$tmp/outpost-tray" ] && [ -x "$tmp/outpost-tray" ] || return 1
  sudo /usr/bin/install -o root -m 755 "$tmp/outpost-tray" "$prefix/" || return 1
  "$prefix/outpost-tray" --enable-login-item || return 1
  agent="gui/$(id -u)/org.outpost.tray"
  if launchctl print "$agent" >/dev/null 2>&1; then
    launchctl kickstart -k "$agent" >/dev/null || return 1
  else
    launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/org.outpost.tray.plist" || return 1
  fi
  printf '菜单栏已显示 Outpost 图标，登录时自动启动。\n'
}

main() {
  releases=https://github.com/AuceptinFang/Outpost/releases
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
      printf '已安装 %s。\n' "$("$prefix/outpost-client" --version)"
      if "$prefix/outpost-client" --help | grep -q 'update'; then
        sudo "$prefix/outpost-client" update || printf '未能更新，继续使用当前版本。\n'
      fi
      if [ "$os" = macos ] && version=$(latest_tag); then
        base="$releases/download/$version"
        tmp=$(mktemp -d)
        trap 'rm -r -- "$tmp"' EXIT
        trap 'exit 1' HUP INT TERM
        { fetch "$base/SHA256SUMS" "$tmp/SHA256SUMS" && install_tray; } ||
          printf '未能更新菜单栏程序。\n'
      fi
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

  version=$(latest_tag) || fail '无法从 GitHub 获取最新发行版，请检查网络后重试。'
  base="$releases/download/$version"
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
  install_tray || printf '未能安装菜单栏程序，可稍后重新运行安装命令。\n'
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
