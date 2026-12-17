# Outpost

Outpost 为团队提供设备登录、限时路由规则和出口访问控制。使用者在网页中登记目标与用途，客户端自动同步有效规则。管理员在控制台管理账号、设备与访问记录。

## 安装客户端

**最简单的方式**是登录团队的 Outpost 控制台，在「设备」或「使用说明」中复制安装命令，在需要接入的电脑上运行。命令已经包含控制台地址。请先核对域名和[安装脚本](web/public/install.sh)。

### Linux 和 macOS

需要普通用户账号、sudo、curl 和 tar。Linux 还需要 systemd、iproute2 和可用的 `/dev/net/tun`。发行包覆盖 x86_64、ARM64，Linux 构建使用 glibc。

没有打开控制台时也可以从 GitHub 安装。把第一行替换为团队提供的 HTTPS 控制台地址。

```sh
OUTPOST_SERVER='https://outpost.example.org'
curl -fsSL https://github.com/AuceptinFang/Outpost/releases/latest/download/install.sh | sh -s -- "$OUTPOST_SERVER"
```

脚本识别平台，下载 GitHub 上的最新发行版并校验 SHA-256，然后调用 sudo 注册系统服务。终端会发起登录。桌面环境按浏览器提示完成 SSO，SSH 用户在自己的浏览器打开终端给出的链接，核对设备后确认绑定。

### Windows x64

用管理员身份打开 64 位 PowerShell，替换第一行地址并执行。脚本会从 Wintun 官网下载并校验驱动。安装后重新打开终端即可使用 CLI。

```powershell
$Server = 'https://outpost.example.org'
& ([scriptblock]::Create((curl.exe -fsSL https://github.com/AuceptinFang/Outpost/releases/latest/download/install.ps1 | Out-String))) -Server $Server
```

## 首次使用

1. 运行 `outpost-client status`，确认连接的是系统服务且配置已同步。没有有效规则时隧道会待机。
2. 在控制台选择「新增路由规则」，填写已获授权的公网 IPv4、/24 至 /32 网段或域名、用途和时长。阅读使用协议后保存。域名在提交时解析为 IPv4 地址。
3. 等待自动同步或执行 `outpost-client sync`。再次运行 `outpost-client status` 查看隧道状态和上次握手时间。
4. 不再需要时撤销规则。用 `outpost-client down` 暂停本机，用 `outpost-client up` 恢复。共用电脑交还前执行 `outpost-client logout`。

升级客户端时运行 `sudo outpost-client update`（Windows 在管理员 PowerShell 中运行 `outpost-client update`），它会安装 GitHub 上的最新发行版。`outpost-client update --check` 只查看是否有新版本。

遇到问题时查看[安装、更新与卸载说明](docs/Devices.md)。也可以[下载发行包及校验文件](https://github.com/AuceptinFang/Outpost/releases/latest)。客户端不需要 OIDC 客户端密钥。

## 流量审计与通知

管理员可查看按用户、目标 IP、时间窗口和放行结果聚合的双向流量。服务端可将报备和撤销事件推送到管理员 Webhook，并将报备与流量增量写入阿里云 SLS。外部投递默认关闭。详见[部署变量、审计字段与健康检查](docs/Audit.md)。

## 部署与发布

以下步骤由管理员在服务器上完成。

### 控制台

控制台就是一个程序 `outpost-server`，网页已经打包在里面。下面以 `https://outpost.example.com` 作为控制台地址。

1. 在服务器上编译，需要 Rust、Node.js 和 pnpm。产物是 `target/release/outpost-server`。

   ```sh
   pnpm install --frozen-lockfile
   pnpm build
   ```

2. 在 SSO 里为 Outpost 新建一个应用，回调地址填 `https://outpost.example.com/auth/callback`，记下签发方地址、客户端 ID 和客户端密钥。密钥存进 `/etc/outpost/oidc.secret`。

3. 启动控制台：

   ```sh
   sudo env OUTPOST_OIDC_ISSUER=https://sso.example.com/application/o/outpost/ \
     OUTPOST_OIDC_CLIENT_ID=outpost \
     OUTPOST_OIDC_CLIENT_SECRET_FILE=/etc/outpost/oidc.secret \
     OUTPOST_OIDC_ORIGIN=https://outpost.example.com \
     OUTPOST_DATA_DIR=/var/lib/outpost \
     target/release/outpost-server
   ```

   它只监听本机的 `127.0.0.1:8700`。

4. 用 Nginx 或 Caddy 把 `https://outpost.example.com` 转发到 `127.0.0.1:8700`，读取超时设为 30 秒以上。

5. 用浏览器打开控制台登录，点右上角的账号，复制「账号标识」。在启动命令里加上 `OUTPOST_OIDC_ADMIN_SUBJECTS=<账号标识>` 后重启，这个账号就成为管理员。多个管理员用英文逗号分隔。

更多选项见 [OIDC](docs/OIDC.md)。

### 出口服务

在控制台所在的 Linux 服务器上运行：

```sh
curl -fsSL https://控制台地址/install-exit.sh | sudo sh
```

脚本从 GitHub 下载最新发行版并校验 SHA-256，安装 `outpost-gateway` 和它的 systemd 服务，打开 IPv4 转发，首次运行时生成密钥，最后打印公钥。把公钥和 `服务器地址:51820` 填进控制台「设置」即可。服务器需要 systemd、nftables 和 `/dev/net/tun`，并放行 UDP 51820。

出口服务默认读取 `/var/lib/outpost/outpost.sqlite3`，监听 `0.0.0.0:51820`，流量从默认路由的网卡出去，不需要配置。要改时在 `/etc/outpost/gateway.env` 里设置 `OUTPOST_GATEWAY_DB`、`OUTPOST_GATEWAY_LISTEN`、`OUTPOST_GATEWAY_TUN` 或 `OUTPOST_GATEWAY_NAT_OUT`，再运行 `sudo systemctl restart outpost-gateway`。再次运行安装命令即可升级，密钥和这份配置保持不变。工作原理见 [出口服务](docs/Gateway.md)。

### 发布

发布跟 `main` 绑定：把 Cargo 工作区版本（如 `0.1.1`）和锁文件的改动合进 `main`，**Publish clients** 工作流会在测试和各平台构建通过后，以 `v0.1.1` 发布五个平台的客户端、两个 Linux 出口服务包、安装脚本与 `SHA256SUMS`。已发布的版本不会重发，也可以在 GitHub Actions 里手动运行这个工作流补发当前版本。发布后，新安装直接取这个版本；已安装的客户端运行 `sudo outpost-client update`（Windows 在管理员终端运行 `outpost-client update`）升级，出口服务重新运行安装命令升级。
