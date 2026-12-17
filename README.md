# Outpost

Outpost 为团队提供设备登录、限时路由规则和网关访问控制。使用者在网页中登记目标与用途，客户端自动同步有效规则。管理员在控制台管理账号、设备与访问记录。

## 安装客户端

**最简单的方式**是登录团队的 Outpost 控制台，在「设备」或「使用说明」中复制安装命令，在需要接入的电脑上运行。命令已经包含控制台地址。请先核对域名和[安装脚本](web/public/install.sh)。

### Linux 和 macOS

需要普通用户账号、sudo、curl 和 tar。Linux 还需要 systemd、iproute2 和可用的 `/dev/net/tun`。发行包覆盖 x86_64、ARM64，Linux 构建使用 glibc。

没有打开控制台时也可以从 GitHub 安装。把第一行替换为团队提供的 HTTPS 控制台地址。

```sh
OUTPOST_SERVER='https://outpost.example.org'
curl -fsSL https://github.com/AuceptinFang/Outpost/releases/download/v0.1.0/install.sh | sh -s -- "$OUTPOST_SERVER"
```

脚本识别平台、下载并校验 SHA-256，然后调用 sudo 注册系统服务。终端会发起登录。桌面环境按浏览器提示完成 SSO，SSH 用户在自己的浏览器打开终端给出的链接，核对设备后确认绑定。

### Windows x64

用管理员身份打开 64 位 PowerShell，替换第一行地址并执行。脚本会从 Wintun 官网下载并校验驱动。安装后重新打开终端即可使用 CLI。

```powershell
$Server = 'https://outpost.example.org'
& ([scriptblock]::Create((curl.exe -fsSL https://github.com/AuceptinFang/Outpost/releases/download/v0.1.0/install.ps1 | Out-String))) -Server $Server
```

## 首次使用

1. 运行 `outpost-client status`，确认连接的是系统服务且配置已同步。没有有效规则时隧道会待机。
2. 在控制台选择「新增路由规则」，填写已获授权的公网 IPv4、/24 至 /32 网段或域名、用途和时长。阅读使用协议后保存。域名在提交时解析为 IPv4 地址。
3. 等待自动同步或执行 `outpost-client sync`。再次运行 `outpost-client status` 查看隧道状态和上次握手时间。
4. 不再需要时撤销规则。用 `outpost-client down` 暂停本机，用 `outpost-client up` 恢复。共用电脑交还前执行 `outpost-client logout`。

遇到问题时查看[安装、更新与卸载说明](docs/Devices.md)。也可以[下载发行包及校验文件](https://github.com/AuceptinFang/Outpost/releases/latest)。客户端不需要 OIDC 客户端密钥。

## 部署与发布

管理员请先配置 [OIDC](docs/OIDC.md) 和 [Linux 网关](docs/Gateway.md)，在「设置」中填写网关地址和公钥，允许设备注册。构建嵌入式网页需要 Rust、Node.js 和 pnpm。

```sh
pnpm install --frozen-lockfile
pnpm build
```

部署新构建的 `target/release/outpost-server` 后，控制台同时提供 `/install.sh` 和 `/install.ps1`，反向代理应允许终端通过 HTTPS 获取这两个静态文件。请勿把控制台地址填成身份提供方地址或 WireGuard UDP 端点。

发布者更新 Cargo 工作区版本、锁文件、两个安装脚本和本页中的版本号后，在 GitHub Actions 的 **Publish clients** 选择默认分支，输入对应的新版本号（如 `v0.1.1`）。工作流在测试和五个平台构建通过后发布归档、安装脚本与 `SHA256SUMS`。已发布版本不会覆盖。
