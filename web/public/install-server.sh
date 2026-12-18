#!/bin/sh
# POSIX sh. Install or upgrade the Outpost console and exit on one Linux server,
# as root. Package-owned files are replaced. /etc/outpost (settings, the SSO
# secret, the exit key and gateway.env) and systemd drop-ins are kept.
set -eu

fail() { printf '%s\n' "$*" >&2; exit 1; }
fetch() {
  curl --proto '=https' --proto-redir '=https' -fsSL --retry 2 --connect-timeout 15 -o "$2" "$1"
}
setting() { sed -n "s/^$1=//p" /etc/outpost/server.env | tail -n 1; }
wait_active() {
  attempts=0
  until systemctl is-active --quiet "$1"; do
    attempts=$((attempts + 1))
    [ "$attempts" -lt 15 ] || fail "$1 没有启动，请用 journalctl -u ${1%.service} 查看原因。"
    sleep 1
  done
  # A bad setting fails right after the process starts; give it a moment.
  sleep 2
  systemctl is-active --quiet "$1" || fail "$1 启动后退出了，请用 journalctl -u ${1%.service} 查看原因。"
}

main() {
  releases=https://github.com/AuceptinFang/Outpost/releases
  mode=${1:-install}
  case "$mode" in install|--check) ;; *) fail '用法: sh install-server.sh  或  sh install-server.sh --check' ;; esac
  [ "$(uname -s)" = Linux ] || fail '服务端只支持 Linux。'
  case "$(uname -m)" in
    x86_64|amd64) arch=x86_64 ;;
    arm64|aarch64) arch=arm64 ;;
    *) fail '仅提供 x86_64 和 ARM64 安装包。' ;;
  esac
  lib=/usr/local/lib/outpost
  if [ "$mode" = install ]; then
    [ "$(id -u)" = 0 ] || fail '请用 root 运行：curl -fsSL https://github.com/AuceptinFang/Outpost/releases/latest/download/install-server.sh | sudo sh'
    [ -d /run/systemd/system ] || fail '需要 systemd。'
    [ -c /dev/net/tun ] || fail '未找到 /dev/net/tun。'
    command -v nft >/dev/null || fail '请先安装 nftables。'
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
  file="outpost-server-linux-$arch.tar.gz"
  files="outpost-server outpost-gateway outpost-server.service outpost-gateway.service"
  tmp=$(mktemp -d)
  trap 'rm -r -- "$tmp"' EXIT
  trap 'exit 1' HUP INT TERM
  printf '下载 Outpost 服务端 %s (linux / %s)\n' "$version" "$arch"
  fetch "$base/SHA256SUMS" "$tmp/SHA256SUMS"
  fetch "$base/$file" "$tmp/package"
  expected=$(awk -v f="$file" '$2==f {print $1}' "$tmp/SHA256SUMS")
  [ "${#expected}" = 64 ] || fail '安装包校验值缺失或重复。'
  digest=$(sha256sum "$tmp/package")
  [ "${digest%% *}" = "$expected" ] || fail 'SHA-256 校验失败，安装已取消。'
  # shellcheck disable=SC2086
  tar -xzf "$tmp/package" -C "$tmp" $files
  for name in $files; do
    [ -f "$tmp/$name" ] && [ ! -L "$tmp/$name" ] || fail "无效文件 $name"
  done
  for name in outpost-server outpost-gateway; do
    [ -x "$tmp/$name" ] || fail "无效文件 $name"
  done
  "$tmp/outpost-gateway" --version
  if [ "$mode" = --check ]; then
    printf 'SHA-256 校验通过，未安装。\n'
    return
  fi

  # The two dynamic service users share only the local gateway sockets.
  getent group outpost-ipc >/dev/null || groupadd --system outpost-ipc
  install -d -o root -m 755 "$lib"
  for name in outpost-server outpost-gateway; do
    install -o root -m 755 "$tmp/$name" "$lib/.$name.new"
    mv -f "$lib/.$name.new" "$lib/$name"
  done
  if [ ! -e /usr/local/bin/outpost-gateway ]; then
    install -d -m 755 /usr/local/bin
    ln -s "$lib/outpost-gateway" /usr/local/bin/outpost-gateway
  fi
  for unit in outpost-server.service outpost-gateway.service; do
    install -o root -m 644 "$tmp/$unit" "/etc/systemd/system/$unit"
  done
  install -d -o root -m 700 /etc/outpost
  if [ ! -e /etc/outpost/server.env ]; then
    (umask 077 && cat > /etc/outpost/server.env) <<'ENV'
# Outpost 控制台配置。改完运行 sudo systemctl restart outpost-server
# SSO 签发方地址和客户端 ID；客户端密钥写进 /etc/outpost/oidc.secret
OUTPOST_OIDC_ISSUER=
OUTPOST_OIDC_CLIENT_ID=
# 浏览器打开控制台的地址，SSO 回调地址是它加上 /auth/callback
OUTPOST_OIDC_ORIGIN=https://outpost.example.com
# 管理员的账号标识，登录后在右上角账号里复制，多个用英文逗号分隔
OUTPOST_OIDC_ADMIN_SUBJECTS=
ENV
  fi
  printf 'net.ipv4.ip_forward = 1\n' > /etc/sysctl.d/90-outpost-gateway.conf
  sysctl -q -w net.ipv4.ip_forward=1
  key=$(OUTPOST_GATEWAY_KEY=/etc/outpost/gateway.key "$lib/outpost-gateway" public-key)
  systemctl daemon-reload

  if [ -z "$(setting OUTPOST_OIDC_ISSUER)" ] || [ ! -s /etc/outpost/oidc.secret ]; then
    printf '%s\n' '已安装，还差登录配置：' \
      '1. 在 SSO 新建应用，回调地址填 <控制台地址>/auth/callback' \
      '2. 编辑 /etc/outpost/server.env，填签发方地址、客户端 ID 和控制台地址' \
      '3. 把客户端密钥写进 /etc/outpost/oidc.secret（chmod 600）' \
      '4. 再运行一次这条安装命令'
    return
  fi
  systemctl enable outpost-server.service outpost-gateway.service >/dev/null 2>&1
  systemctl restart outpost-server.service
  wait_active outpost-server.service
  systemctl restart outpost-gateway.service
  wait_active outpost-gateway.service
  printf '%s\n' "控制台和出口服务已启动，控制台监听 127.0.0.1:8700，请用反向代理把 $(setting OUTPOST_OIDC_ORIGIN) 转发过去。" \
    '出口公钥（填进控制台「设置 → 出口公钥」，出口地址填 服务器地址:51820）：' "$key"
}

# Keep the invocation last so a truncated download cannot run a partial installer.
main "$@"
