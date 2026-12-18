# Gateway 权限检查与常驻转发服务

`outpost-gateway` 包含三部分能力：
1. `outpost-gateway serve`：常驻 WireGuard 出口守护进程，定期从控制台接收策略快照，对每个入站/回程 IPv4 数据包在内存中按设备与最新报备实时校验放行，经出口 TUN 交由宿主机内核转发与 NAT。
2. `outpost-gateway public-key`：打印出口公钥，供填进控制台「设置 → 出口公钥」。私钥不存在时先生成 `0600` 权限的 `/etc/outpost/gateway.key`。
3. `outpost-gateway check`：供本机管理员核对控制台 SQLite 中的一次授权决策，不操作网卡或防火墙。

## 安装出口服务（Linux）

出口服务和控制台一起由 `install-server.sh` 安装，步骤见 [README](../README.md#部署与发布)。脚本安装 `/usr/local/lib/outpost/outpost-gateway` 与 `outpost-gateway.service`，写入 `/etc/sysctl.d/90-outpost-gateway.conf` 打开 IPv4 转发，生成密钥后启动服务并打印公钥。再次运行即升级，保留密钥、`/etc/outpost/gateway.env` 和 systemd drop-in。

`serve` 不接受命令行参数，默认值都可用环境变量覆盖，systemd 服务从 `/etc/outpost/gateway.env` 读取：

| 变量 | 默认 |
|---|---|
| `OUTPOST_GATEWAY_SOCKET_DIR` | systemd 配置为 `/run/outpost`，需与 Server 一致 |
| `OUTPOST_GATEWAY_DB` | 手动启动且未配置套接字目录时，使用只读数据库 `/var/lib/outpost/outpost.sqlite3` |
| `OUTPOST_GATEWAY_KEY` | systemd 凭据中的 `gateway.key`，否则 `/etc/outpost/gateway.key` |
| `OUTPOST_GATEWAY_LISTEN` | `0.0.0.0:51820` |
| `OUTPOST_GATEWAY_TUN` | `outpost0` |
| `OUTPOST_GATEWAY_WORKERS` | 可用逻辑 CPU 数，默认最多 16，手动可设 1–64 |
| `OUTPOST_GATEWAY_NAT_OUT` | 默认路由的网卡 |

安装脚本创建专用组 `outpost-ipc`。两个 systemd 服务以不同的动态用户运行，共用该组访问 `/run/outpost` 下的策略和审计套接字。不要给其他账号加入这个组。升级时一并安装两个服务文件并重启。控制库目录仍为 0700，网关不需要访问控制库或 SSO 凭据。

出口仍需监听 WireGuard UDP 端口。多网卡部署可在 `gateway.env` 中把 `OUTPOST_GATEWAY_LISTEN` 限定到对外提供服务的网卡地址。网关仅保留 `CAP_NET_ADMIN`，用于创建 TUN 和配置 nftables。服务启动时要求 IPv4 转发已打开，停止时自动清理它创建的 nftables NAT 表。

出口隧道网段为 `10.126.0.0/16`（出口自身占 `10.126.0.1/16`，设备按 `devices.id` 确定性分配 `10.126.0.2` 起）。该网段避开了 Tailscale 使用的共享地址段。部署前应检查与现有局域网及 VPN 路由是否重叠。升级时请同步更新 Server、Gateway 与客户端，重启服务并刷新设备配置。设备地址由 ID 计算，无需迁移数据库或重新配对。

出口逐包检查报备到期时间和源地址。账号禁用、设备撤销和手动撤销报备在下一次策略刷新时对两个方向生效。出口的独立策略线程每秒通过 `outpost.policy.sock` 获取有效设备和最近 24 小时的报备范围，保留已撤销或已到期的覆盖规则。单次读取超时为 1 秒，快照上限为 64 MiB，实际延迟还取决于查询耗时和调度。首次读取失败会阻止启动。运行中任何一次读取失败都会清空策略并断开所有设备，直到成功读取新快照后才允许仍有权限的设备重新握手。

策略线程负责读取并构建快照。各转发线程在批次之间优先应用快照，读取失败会立即清空授权，快照从开始读取算起超过 2 秒也会失效。策略线程意外退出时网关停止转发并报错退出，由 systemd 重启。

## 多核转发与排队

Linux 出口在同一个 UDP 端口上使用 64 个数据接收队列，握手等控制报文单独排队。内核按 WireGuard 接收索引选择队列，设备换公网 IP、端口或重新握手时仍由原线程处理。索引只用于分流，转发前仍须通过 WireGuard 认证和报备检查。安装 `SO_ATTACH_REUSEPORT_CBPF` 失败时启动会报错。macOS 共用 UDP 接收套接字，在用户态分发。

新设备优先分配到空队列，并在转发线程之间分散。策略刷新保留已有设备的队列和会话。设备比队列多时会共用队列，同一队列内仍可能互相影响。单台设备的加解密由一条线程处理。修改线程数后重启网关，客户端无需改配置。

每条线程轮转处理各队列的 UDP 和回程流量，每次最多处理 32 个包。TUN 读取线程按目标隧道地址投递，单个队列满 256 包时丢弃新包，继续处理其他队列。非阻塞发送临时不可写或被中断时只重试一次。

排查丢包时，分别检查以下位置。

- 网关日志每 5 秒汇报非零的用户态排队丢包（`gateway queue drops`）与发送失败（`gateway send drops`）。`retries` 包含重试成功的次数。
- Linux 上可用 `ss -u -a -n -m 'sport = :51820'` 查看各套接字的队列与丢包计数。主机 `/proc/net/snmp` 的 UDP `RcvbufErrors` 包含其他进程的接收缓冲区丢包。
- 审计里的放行表示策略允许，无法证明数据包已送达。

## 权限检查 CLI（`check`）

在工作区根目录运行以下命令。示例假定管理员已从受信任的控制台记录中确认用户 ID 为 1、设备 ID 为 10。数据库路径和标识都必须来自可信来源。命令本身不验证设备公钥持有权，也不接受用户自行声明的身份作为登录依据。

```sh
cargo run --locked -q -p outpost-gateway -- check ./outpost.sqlite3 1 10 192.0.2.128
```

参数依次为数据库文件路径、用户 ID、设备 ID 和单个目标 IP。设备 ID 是 `devices.id`，用户 ID 是 `users.id`。报备按用户归属，同一用户已登记且未撤销的设备共享报备范围。

| 退出码 | 含义 | 示例 |
| --- | --- | --- |
| 0 | 当前允许，含报备 ID 和到期时间（UTC Unix 秒） | `{"action":"allow","application_id":2,"expires_at":1797500000}` |
| 1 | 当前拒绝 | `{"action":"deny","reason":"expired"}` |
| 2 | 参数、数据库或运行错误，详情写入标准错误 | 也按拒绝处理 |

只接受成功完成且返回允许的检查。拒绝原因包括地址不合规（`invalid_destination`）、账号或设备不可用或归属不符（`inactive_identity`）、没有匹配报备（`no_application`）、报备撤销（`invalidated`）、报备到期（`expired`）。

## 判定规则

每次检查用同一条 SQL 语句读取身份和报备，使用 SQLite 当前 UTC 时间，不缓存结果。账号禁用、设备撤销或报备撤销提交后，下一次检查即生效。查询不依赖历史允许结果。

1. 只允许报备公网 IPv4 地址及 /24 至 /32 的网段。私网、运营商级 NAT、本机、链路本地、协议保留、基准测试、组播和保留段均不可报备。文档示例段可供测试使用。出口拒绝所有 IPv6 目标，包括 IPv4 映射地址。历史 IPv6 报备保留供审计，不再下发或授权。账户须启用，设备须属于该用户、已登记且未撤销。启用 SSO 后只接受当前身份提供方签发的账户。
2. 按目标地址查找所有已提交且覆盖它的报备，选择提交时间最晚的一单。同一秒内以较大的报备 ID 为准。尚未提交的记录不参与判定。
3. 仅当选中的报备未撤销且当前时间严格早于到期时间时允许。最新报备过期或撤销后，重叠部分不会回退到之前的授权。再次提交符合条件的新报备可以重新授权。

例如，第一单覆盖 `192.0.2.0/24` 至 18 点，第二单覆盖 `192.0.2.128/25` 至 16 点。16 点整起后半段拒绝，前半段仍可持续到 18 点。撤销第二单只使后半段立即拒绝。

报备可以填写域名。Server 在提交时解析一次，只保留 IPv4 地址，每个地址存为 `/32`，同时保留域名供界面和审计显示。没有 IPv4 地址或任一 IPv4 地址不符合报备规则时，整张报备被拒绝。后续 DNS 变化不会自动更新授权范围。

## 本地验收

```sh
cargo test --locked -p outpost-gateway --test policy
```

测试使用临时 WAL 数据库及 Server 迁移，覆盖跨用户和设备隔离、禁用及撤销、同秒重叠、边界地址、到期、未来记录、缺失数据库和 CLI 返回值。无需网络配置权限。
