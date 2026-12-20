# Outpost

面向团队的按需透明出口工具：在网页报备目标 IP/域名和时长，客户端自动走 WireGuard 隧道直连（免配代理），到期或撤销自动断流，全程留审计记录。

## 安装客户端

登录控制台在「设备」或「使用说明」直接复制带好地址的安装命令；也可以手动把下面第一行换成你的控制台地址运行：

**macOS / Linux**（普通用户运行，自动请求 `sudo`；Linux 需 `systemd`、`iproute2`、`/dev/net/tun`）：

```sh
OUTPOST_SERVER='https://outpost.example.org'
curl -fsSL https://github.com/AuceptinFang/Outpost/releases/latest/download/install.sh | sh -s -- "$OUTPOST_SERVER"
```

**Windows x64**（管理员 PowerShell 运行，自动装 Wintun，装完重开终端）：

```powershell
$Server = 'https://outpost.example.org'
& ([scriptblock]::Create((curl.exe -fsSL https://github.com/AuceptinFang/Outpost/releases/latest/download/install.ps1 | Out-String))) -Server $Server
```

装完会自动打开浏览器完成 SSO 登录；SSH 远程终端按提示打开链接点一次确认即可。macOS / Windows 还会装上托盘（菜单栏或通知区域的旗子图标），可以连接、断开、打开控制台；「退出 Outpost」会先断开隧道。

## 日常使用

在控制台点「新增路由规则」填目标（公网 IPv4、`/24`～`/32` 或域名）与时长，保存后客户端自动拉起隧道，直接访问目标即可。

| 命令 | 说明 |
| --- | --- |
| `outpost-client status` | 查看隧道与生效规则 |
| `outpost-client down` / `up` | 暂停 / 恢复本机 |
| `outpost-client logout` | 解绑本机（交还共用电脑前执行） |
| `sudo outpost-client update` | 升级客户端（Windows 管理员终端去掉 `sudo`；加 `--check` 仅检查） |
| `sudo outpost-client uninstall` | 卸载（保留设备身份，重装无需重新配对） |

## 服务端部署（Linux）

控制台和出口服务装在同一台机器上（需 `systemd`、`nftables`、`/dev/net/tun`）：

1. 安装（升级也重跑这一句，配置与数据保留）：
   ```sh
   curl -fsSL https://github.com/AuceptinFang/Outpost/releases/latest/download/install-server.sh | sudo sh
   ```
2. 在 SSO 建应用（回调填 `https://你的域名/auth/callback`），将配置写入 `/etc/outpost/server.env`，密钥写入 `/etc/outpost/oidc.secret`（权限 `600`）。
3. 重跑第 1 步启动服务，记下输出的**出口公钥**。
4. 用 Caddy / Nginx 将 `https://你的域名` 反代到 `127.0.0.1:8700`（读超时 `>= 30s`），防火墙放行 **UDP 51820**。
5. 登录网页点右上角复制「账号标识」填进 `OUTPOST_OIDC_ADMIN_SUBJECTS` 并 `sudo systemctl restart outpost-server`，再进「设置」填入 `服务器地址:51820` 和出口公钥。

## 开发与文档

- 源码构建（需 Rust / Node / pnpm）：`pnpm install --frozen-lockfile && pnpm build`，产物在 `target/release/`。
- 发布：改 `Cargo.toml` 版本与 `Cargo.lock` 合入 `main` 自动触发 GitHub Releases 构建。
- 详细说明：[客户端与卸载](docs/Devices.md) · [出口与规则](docs/Gateway.md) · [OIDC 与反代](docs/OIDC.md) · [审计、Webhook 与 SLS](docs/Audit.md) · [发行包](https://github.com/AuceptinFang/Outpost/releases/latest)
