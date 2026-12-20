# Outpost 设备配对与配置同步

## 从网页安装

登录 Outpost，在「设备」或「使用说明」选择目标系统，点击「复制安装命令」。在要绑定的设备上执行。Linux 和 macOS 使用普通终端，Windows x64 使用管理员 PowerShell。只有本机回环地址可以使用 HTTP，远程控制台需要 HTTPS。管理员暂停注册时安装入口会隐藏。

安装脚本会从 [GitHub Releases](https://github.com/AuceptinFang/Outpost/releases) 下载当前版本。可以先点击「查看脚本」。只验证下载、校验和与客户端版本时，在 Unix 终端执行下面的命令，不需要 sudo。

```sh
curl -fsSL https://github.com/AuceptinFang/Outpost/releases/latest/download/install.sh | sh -s -- --check
```

- 桌面默认自动打开浏览器。如果没打开，请执行 `outpost-client up --no-browser --server https://你的控制台地址`，打开终端中的链接。浏览器和终端不必在同一台机器。
- 网页的「在线」反映配置同步。要核实隧道状态，请运行 `outpost-client status`。若提示「未启用」，先检查服务是否注册，并确认没有设置开发环境变量 `OUTPOST_CLIENT_DIR`。
- Linux 可用 `systemctl status outpostd` 检查服务，macOS 用 `launchctl print system/org.outpost.outpostd`，Windows 用 `Get-Service outpostd`。校验失败时请停止安装，检查网络和版本。

### 菜单栏和托盘

macOS 和 Windows 的安装脚本还会安装 `outpost-tray`，并设为登录时启动。macOS 显示在菜单栏，Windows 显示在通知区域。图标为实心旗帜表示隧道已连接，变淡或变灰表示未连接。菜单只有四项：

- 状态：已连接时附带隧道地址，出错时显示原因。
- 连接、断开或登录，按当前状态显示其中一个。
- 打开控制台。新设备等待确认时变为「在网页确认绑定…」。
- 退出 Outpost：先断开隧道、撤掉路由，再退出托盘。再次打开托盘或下次登录时自动恢复连接。退出前已经手动断开的，保持断开。注销或关机不会断开，系统服务开机后照常恢复隧道。

托盘只通过本机 IPC 操作系统服务。关闭登录启动：macOS 在「系统设置 › 通用 › 登录项」，Windows 在「设置 › 应用 › 启动」。Linux 请用 `outpost-client status`。`outpost-client update` 只替换 `outpost-client` 和 `outpostd`。要更新托盘，请重新运行安装命令。

### 更新和卸载

安装脚本总是安装 GitHub 上的最新发行版，即 **Publish clients** 工作流发布的版本。升级客户端用 CLI：

- `outpost-client update --check`：查看是否有新版本，不需要管理员权限。
- `sudo outpost-client update`：升级到最新发行版。Windows 在管理员 PowerShell 中运行 `outpost-client update`。
- 重复运行安装命令会复用已注册服务，先升级再登录。

升级只升不降。新版本的安装包必须与该发行版 `SHA256SUMS` 中的校验值一致，新 `outpost-client --version` 必须报出发行版的版本号，满足后才会替换 `outpost-client` 与 `outpostd` 并重启服务，期间隧道会短暂中断。任何一步失败都保留原程序。设备身份不受影响，无需重新配对。

Windows 旧服务如果只有 `--service` 参数，原地升级后会保留设备身份，仅允许管理员和 SYSTEM 操作。请在管理员 PowerShell 中运行客户端命令。若要绑定安装账号并允许该账号在普通终端操作，请先执行 `outpost-client logout`，再注销服务、重新安装并配对。

v0.1.0 没有 `update` 命令。Windows 请按上面的步骤退出后重装。Linux 和 macOS 先执行 `outpost-client down`，用下面的卸载命令注销服务，保留身份，再用原操作账号重新运行安装命令。

彻底退出账号时，先在联网状态下执行 `outpost-client logout`，确认成功后再注销服务。卸载命令保留程序文件，便于重装。

```sh
# Linux / macOS，适用于网页安装的客户端
sudo /opt/outpost/outpost-client uninstall
```

```powershell
# Windows 管理员 PowerShell
& "$env:ProgramFiles\Outpost\outpost-client.exe" uninstall
```

如需移除程序文件，请确认没有其他服务在使用。Unix 脚本安装位置为 `/opt/outpost`，命令链接为 `/usr/local/bin/outpost-client`。Windows 安装位置为 `%ProgramFiles%\Outpost`，删除后可从系统 Path 移除该项。

## 进程与身份

客户端只有两个程序。`outpost-client` 负责发命令，`outpostd` 持有设备密钥、办理配对和同步报备。执行 `status --json` 可通过 `system_service` 查看当前连接的是系统服务还是用户进程。

- 安装过系统服务时，CLI 默认连接该服务。服务停止或权限不足时，CLI 直接报错，不启动第二个进程。
- 未安装时，`up` 可以按原有方式启动同目录的用户级 `outpostd`。显式指定 `OUTPOST_CLIENT_DIR` 也会选择独立的用户进程，适合开发和本机测试。该目录必须使用绝对路径。系统服务始终使用自己的数据目录。
- 两种模式分别保存设备身份。升级旧版本前先用旧版 CLI 执行 `stop`。新版本使用本机套接字或命名管道，不再读取旧的回环端口和 `control.json`。从用户进程转为系统服务时，需在控制台重新确认设备。

Server 提供浏览器登录、设备管理和配置。只有启用 [OIDC](OIDC.md) 后才开放设备 API。浏览器会话、设备同步令牌、客户端 WireGuard 密钥彼此独立。Server 的 OIDC client secret 不分发给设备。配对时守护进程本机生成 X25519 密钥对，只上传公钥、设备名和系统类型。用户在 Server 网页输入配对码，核对公钥并确认账号归属。Server 只保存配对码和设备令牌的 SHA-256 摘要。配对码 5 分钟内有效，仅能完成一次绑定。配对不能代替 WireGuard 握手。

客户端私钥和同步令牌保存在对应数据目录的 `device.json`，使用临时文件原子替换。Unix 下目录为 0700，文件为 0600。Windows 使用当前用户本地数据目录的继承权限。当前未接系统密钥链，文件内容未加密。不要共享、上传或把它打包进日志。

## 系统服务

服务注册使用 [service-manager](https://docs.rs/service-manager/)，Windows 通过 [windows-service](https://docs.rs/windows-service/) 处理服务控制事件。两个程序通过 [interprocess](https://docs.rs/interprocess/) 通信。

| 平台 | 系统服务 | 本机访问控制 |
| --- | --- | --- |
| Linux | systemd 的 `outpostd.service`，使用动态服务账号，能力限制为 `CAP_NET_ADMIN` | `/run/outpostd/control.sock`，按连接方的 UID 检查 |
| macOS | launchd 的 `org.outpost.outpostd`，系统级 LaunchDaemon | `/var/run/outpostd/control.sock`，按连接方的 UID 检查 |
| Windows | Windows 服务 `outpostd`，由系统服务管理器启动 | 本机命名管道 `\\.\pipe\outpostd` 仅授权 SYSTEM、管理员和已配置的操作账号 SID，CLI 核对服务进程 ID |

管理员先将两个程序放入同一受保护目录。Unix 上，`outpostd` 和各级父目录应由 root 持有，组和其他用户不可写。Windows 上使用 Program Files 下的安装目录，并将官方 `wintun.dll` 放在 `outpostd.exe` 同目录。注册命令无需参数，直接使用已安装的程序路径，不复制开发目录中的文件。

Unix 下通过 `sudo` 安装时会自动授权当前调用用户（`SUDO_UID`）。Windows 绑定运行 `outpost-client install` 的账号 SID。如果在提权时输入其他管理员的凭据，授权会授予该管理员账号。

```sh
sudo /usr/local/bin/outpost-client install
```

注册完成后，普通用户首次执行 `up` 时指定控制台地址即可完成登录绑定并保存，后续 `up` 无需重复填写；需要更换控制台时先执行 `logout`：
- **桌面环境（0 次点击）**：`up` 会临时监听本机 `127.0.0.1` 回环端口并自动打开浏览器走 `/auth/cli`（PKCE）；若浏览器已有 SSO 登录态，将自动回跳本机并直接完成绑定。
- **SSH 无头环境或 `--no-browser`（1 次点击）**：自动降级为带码确认链接（`/#/devices?code=...`），打开链接后页面自动核对设备，仅需点 1 次「确认绑定」，终端原地等待绑定完成。

```sh
outpost-client up --server https://console.example --name my-laptop
outpost-client status --json
outpost-client down
```

系统服务的设备状态保存在 Linux 的 `/var/lib/outpostd/client`、macOS 的 `/var/db/outpostd` 或 Windows 服务账号的本地应用数据目录。卸载时由管理员执行 `outpost-client uninstall`，设备身份保留。更换本机操作员之前请先执行 `logout`，避免新账号继承原设备凭据。

## 用户进程本机验收

在仓库根目录执行，先按 [OIDC](OIDC.md) 启动 Server。客户端不需要 sudo。

```sh
cargo build --locked -p outpost-client
target/debug/outpost-client up --server http://127.0.0.1:8700 --name my-laptop
```

桌面环境会自动打开浏览器完成登录绑定；若使用 `--no-browser` 或在无头环境运行，打开命令输出的带码链接即可核对公钥并一键确认绑定。只绑定本人发起且公钥与终端一致的设备。异机访问时 Server 地址必须使用 HTTPS，默认回环监听需由可信反向代理提供服务，详见 OIDC 文档。

| 命令 | 行为 |
| --- | --- |
| `up` | 恢复当前身份并开始同步。初次登录需指定 Server，后续自动沿用已保存地址 |
| `status` | 显示设备状态、配对信息或上次获取的配置 |
| `sync` | 立即同步一次 |
| `down` | 暂停同步并向 Server 通知离线，保留设备身份 |
| `logout` | 撤销当前设备或待处理配对，Server 确认后删除本机身份 |
| `stop` | 仅用于退出用户进程，保留身份及暂停状态 |

以上设备命令都支持 `--json`。浏览器退出只影响网页会话。管理端撤销设备、禁用账号均会立即废止对应设备的同步凭据，客户端下一次同步会清除失效身份。恢复账号后需要重新配对。

## 策略变更推送

设备用令牌通过 `GET /api/v1/client/watch` 建立 SSE 连接。新增或撤销报备时，Server 通知该账号的所有监听连接。撤销设备或禁用账号只通知受影响的设备。修改出口地址或公钥时直接广播，修改报备时长、注册开关或审计窗口不会触发设备同步。出口通过独立的本机长连接接收策略变更，详见 [出口策略同步](Gateway.md)。

每次连接成功时，Server 先发送当前策略版本。客户端将其与上次同步返回的 `X-Outpost-Policy-Version` 比较，版本不同才请求 `/sync` 获取配置。空闲时 Server 每 25 秒检查一次版本并发送保活注释。客户端无需回复，保活不写数据库。单进程内的变更在提交后立即通知，其他进程写入的变更在下次保活时检查。

每条连接持续 9 至 10 分钟，按设备错开结束时间。客户端断线后自动重连，通过首条版本通知补上断线期间的变更。连续重连失败时，客户端清空配置并停止隧道，恢复连接后重新同步。

每个 Server 进程最多保留 2048 条监听，同一设备允许 3 条连接短暂重叠。达到单设备或全局上限时，已监听的设备重连会替换本设备最旧的连接。全局满员时，没有已有连接的设备会收到 HTTP 429。执行 `down` 会暂停设备并关闭它的全部监听，执行 `up` 可恢复同步，无需重新配对。

反向代理需要透传版本头和设备令牌，并关闭 SSE 响应缓冲。建议读取超时设为 60 秒，示例见 [OIDC](OIDC.md)。

## Server 网页配置

- 「设置」可控制是否允许注册新设备，并配置出口地址和出口公钥。关闭注册会同时取消待确认配对。地址和公钥须同时填写或留空。管理员名单仍由 Server 环境变量配置。
- 「设备」显示授权状态、最近同步时间和最近代理活动时间。最近同步只记录客户端成功请求完整配置的时间。最近代理活动来自网关放行的双向数据包，通常每 5 秒上报一次。空闲、握手和拒绝流量都不会刷新代理活动。管理员可以查看全部设备，普通用户只能查看自己的设备。
- 升级时请同时更新 Server、控制台、网关和所有客户端（`outpost-client update`），确保协议版本一致。旧版客户端无法解析新版配置，也不会改用 SSE 监听，升级 Server 后在更新前无法同步。Server 启动时自动新增时间和暂停字段，保留原有配对。旧版最近联系时间包含心跳，无法推断实际同步或代理活动。新字段显示「—」直至首次记录相应事件。
- 已批准的设备会收到登记的出口公开信息、本设备的隧道地址（从 `172.31.240.0/20` 分配，客户端使用 `/32`）以及本人的有效报备范围与到期时间。重叠部分按最新提交覆盖，撤销或过期不恢复旧授权。控制台升级或暂时不可用时，客户端保留已同步的配置和隧道，在后台重连，托盘显示「控制台暂时不可用」。出口逐包检查规则，报备到期后路由自动撤销。只有控制台返回授权失效、执行 `logout` 或 `down`、报备全部到期时才会拆除隧道。
- 系统服务模式（`sudo outpost-client install`）下，`outpostd` 在收到出口配置与有效报备后会自动建立 TUN 网卡与 WireGuard 隧道，按报备 CIDR 动态增删系统路由（自动排除出口自身公网 IP 防止回环），并在 `down`、`logout`、报备到期或服务退出时自动回收路由与网卡。用户进程模式仅同步配置，不修改系统路由。出口侧服务部署见 [Gateway](Gateway.md)。

## 回归测试

在完成前端生产构建及 `cargo build --locked --workspace --all-features` 后运行 `TEST_DEVICES=1 node tests/oidc.mjs`，可通过 CHROME 指定 Chromium 路径。测试在临时目录运行独立 Server、CLI 和守护进程，使用本地 ES256 身份服务，浏览器完成授权码回调与设备确认，无需真实账号或系统网络权限。
