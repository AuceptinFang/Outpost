# 报备通知和流量审计

服务端和出口应使用同一版本、同一台主机。使用安装包部署时，SQLite 文件由服务端独占访问。先备份数据库，再更新服务端和出口。服务端启动时执行迁移。未设置外部目标时，本地流量审计和操作记录仍可用，不发送网络通知。启用目标后只投递新事件，旧报备不会自动重放。

## 部署配置

下面的配置只交给 `outpost-server`，修改后重启服务。Webhook 和 SLS 可分别启用。所有配置项都支持直接值和同名的 `_FILE` 文件值，二选一。文件应只允许服务账号读取。使用 systemd 的 DynamicUser 时，可以用 `LoadCredential=` 和 `Environment=变量_FILE=%d/凭据名` 提供文件。

```ini
# 管理员接收服务，URL 可使用 OUTPOST_WEBHOOK_URL_FILE
OUTPOST_WEBHOOK_URL=https://notify.example.org/outpost
OUTPOST_WEBHOOK_SECRET_FILE=/run/credentials/outpost-server.service/webhook-secret

# 完整的 Project 域名，包含协议和项目名，不带 API 路径
OUTPOST_SLS_ENDPOINT=https://example-project.cn-hangzhou.log.aliyuncs.com
OUTPOST_SLS_LOGSTORE=outpost-audit
OUTPOST_SLS_ACCESS_KEY_ID_FILE=/run/credentials/outpost-server.service/sls-id
OUTPOST_SLS_ACCESS_KEY_SECRET_FILE=/run/credentials/outpost-server.service/sls-secret
# 若使用 STS，同时配置安全令牌，到期前更新凭据并重启服务
# OUTPOST_SLS_SECURITY_TOKEN_FILE=/run/credentials/outpost-server.service/sls-token
```

公网和内网目标均需 HTTPS，只有本机回环 IP 允许 HTTP。服务不会跟随重定向。配置不完整、文件缺失或目标地址无效会导致启动失败。不要把含凭据的 URL 和密钥写进仓库、浏览器或客户端。给 SLS 写入身份分配目标 Logstore 的最小写权限。报备原因、账号标识、显示名与访问目标属于敏感数据，请限制接收端访问和保留时间。

## 投递语义

| 事件 | 目的地 | 内容 |
| --- | --- | --- |
| `application.submitted` | Webhook、SLS | 提交时的报备快照 |
| `application.revoked` | Webhook、SLS | 手动撤销后的快照，包含撤销时间 |
| `traffic.delta` | SLS | 每批新增加的双向包数和 IP 字节数 |

报备快照包含 `event_id`、`event`、`occurred_at`、`application_id`、`actor_id`、`user_id`、`subject`、`username`、`targets`、`hosts`、`reason`、`agreement_version`、`submitted_at`、`expires_at` 和 `invalidated_at`。`actor_id` 是操作人，`user_id`、`subject` 和 `username` 始终指提交人（`username` 为最近一次成功获取到的用户名，可能为空、沿用上次结果或变更）。管理员代撤时，这两个用户 ID 不同。时间使用 Unix 秒。域名保存在 hosts，实际授权的网段和解析结果保存在 targets。自然过期由 expires_at 表示。

Webhook 向配置的地址 POST JSON，每个事件一个请求。接收端用 `Idempotency-Key` 去重，返回 2xx 表示成功。建议配置签名密钥。接收端按以下步骤验签。

1. 读取 `X-Outpost-Timestamp`，校验与本机时间的差值。
2. 将时间戳原文、一个英文句点和原始 JSON 字节依次拼接，用共享密钥计算 HMAC-SHA256。
3. 把结果的小写十六进制字符串加上 `sha256=` 前缀，与 `X-Outpost-Signature` 做恒定时间比较。

SLS 使用 [PutLogs](https://www.alibabacloud.com/help/en/sls/developer-reference/api-sls-2020-12-30-putlogs) 的负载均衡写入路径，使用阿里云 Rust SDK 的 Protobuf 编码、签名组件和 LZ4 块压缩。Source 为 `outpost`，Topic 为 `audit`。日志时间是投递时间，事件时间以 occurred_at 或 window_start 为准。Logstore 中为需要检索的字段配置索引，包数、字节数和时间字段建议使用 long。先按 event_id 去重，再按以下维度累加 packets 和 bytes，避免重试导致重复统计。

```text
window_start, window_seconds, user_id, dest_ip, action
```

出口每 5 秒更新本地统计。SLS 的 `traffic.delta` 按上面的维度汇总，沿用「设置」中的流量审计窗口，默认 20 分钟。窗口结束后等待 10 秒，收齐最后几秒的增量再投递。每组通常只发一条日志，多个分组合并到同一个请求，每批最多 512 条。没有流量时不发空日志。报备提交和撤销仍立即入队。

「待投递」包含 SQLite 中正在累计的分组。只累计启用 SLS 期间收到的增量，重启后继续累计。分组进入发送队列后，重试沿用原内容和 `event_id`。此后收到的迟到增量沿用原来的 `window_start`，在下一个窗口结束后用新的 `event_id` 补发。

流量 `event_id` 保留 `flow-` 前缀和行号。新版本把中间的 128 位批次 ID 从 32 个十六进制字符改为 22 个区分大小写的 Base64URL 字符，每条少 10 字节。已入队事件保持原样。消费端应按完整字符串区分大小写去重，兼容新旧两种格式。

报备和待投递事件在同一个 SQLite 事务中提交。两个目的地独立重试，延时从 1 秒递增到最多 5 分钟，单次请求超时 8 秒。远端成功后本地未收到响应可能导致重复投递，失败重试也可能改变到达顺序。保留期内会持续尝试，成功后删除对应队列项。更换接收端前请确认已清空旧队列，避免积压数据送往新目标。

## SLS 成本控制

先确认 Logstore 的计费模式。按[写入数据量计费](https://help.aliyun.com/zh/sls/billing-per-amount-of-data-written)时，计量依据是压缩前的原始数据量，前 30 天存储已包含。保留 30 天以内时，缩短保留期不会再省存储费。按[使用功能计费](https://help.aliyun.com/zh/sls/billable-items)时，精简索引可以同时减少索引流量和索引存储。LZ4 主要减少传输量和日志本身的存储量。

| 查询需求 | 建议配置 |
| --- | --- |
| 只留存，另行导出分析 | 无需检索时可不开索引 |
| 按事件、用户、目标 IP 和放行结果查原文 | 使用[四字段检索模板](sls-audit-keys.json)，保留完整日志，关闭全文索引和自动添加字段 |
| 在 SLS 中去重并统计流量 | 在模板上添加区分大小写且不分词的 `event_id`（text），以及 `window_start`、`window_seconds`、`packets`、`bytes`（long）。把参与 SQL 分析的字段的 `doc_value` 设为 `true` |

### 配置专用 Logstore

在仓库根目录运行 [SLS 配置脚本](../scripts/sls_audit.py)。没有云端账号时，可用 Python 3.10 及以上离线查看新建方案。示例保留 30 天，前 7 天热存储，之后 23 天低频存储。

```sh
python3 scripts/sls_audit.py --offline --region cn-hangzhou \
  --project example-project --logstore outpost-audit --create-days 30
```

脚本针对只检索原文的专用库。新库使用标准型、1 个初始 Shard 和[按使用功能计费](https://help.aliyun.com/zh/sls/developer-reference/api-sls-2020-12-30-updatelogstoremeteringmode)。已有库保留总天数、分片数量和已有的分层策略。原先全部热存储且超过 7 天的库改为[前 7 天热存储，余下低频存储](https://help.aliyun.com/zh/sls/developer-reference/api-sls-2020-12-30-updatelogstore)。

**应用时会切换计费模式并用四字段模板替换已有索引**，关闭全文和扫描索引。先核对告警、仪表盘及 SQL 依赖。需要在 SLS 做去重统计的库请按上表单独配置。报备和流量共用一个库，两类日志都会受影响。

在线使用已有 Project。管理环境通过环境变量提供 `ALIBABA_CLOUD_ACCESS_KEY_ID`、`ALIBABA_CLOUD_ACCESS_KEY_SECRET`，使用 STS 时另设 `ALIBABA_CLOUD_SECURITY_TOKEN`。管理身份需要读写目标库、索引和计费模式的权限。Outpost 运行身份仍只授予写入权限。设置实际的 `REGION`、`PROJECT` 和 `LOGSTORE` 后，用 uv 运行带有 SDK 依赖的脚本。

```sh
# 默认只读预览。新建时在两条命令后都加上 --create-days 30
uv run --python 3.12 scripts/sls_audit.py --region "$REGION" --project "$PROJECT" --logstore "$LOGSTORE"
uv run --python 3.12 scripts/sls_audit.py --region "$REGION" --project "$PROJECT" --logstore "$LOGSTORE" --apply
```

已有库的配置快照写入 `target/sls-before-*.json`，仅包含配置，不含日志。脚本依次调用管理接口，完成后读回核对。中途失败时已完成的操作仍生效，重新预览可查看剩余变更。用 [CloudLens for SLS 的计费资源监控](https://help.aliyun.com/zh/sls/view-data-reports-2) 对比相近业务量下的日写入量、索引流量和存储量。旧数据到期前，存储费降幅会滞后。

## 流量和权限

管理员进入「流量审计」可按用户、目标 IPv4 和放行或拒绝筛选，显示最近更新的 200 个分组。管理员身份由 `OUTPOST_OIDC_ADMIN_SUBJECTS` 指定。普通账号无权查看。管理员 API 为 `GET /api/v1/audit`，可选参数为 `user_id`、`dest_ip`、`action=allow|deny`。API 沿用控制台会话和请求头要求。管理操作记录仍在「操作记录」。

- 在「设置」调整流量审计窗口，默认 20 分钟，范围 1 到 1440 分钟。UTC 时间按窗口对齐，变更后的计数独立分组。
- 只记录已认证设备可归属的 IPv4 策略判定。回程按远端 IP 计入同一组。放行代表策略决定，不保证对端已收到。未知 Peer、无效报文、客户端本地拦截和出口未收到的访问不会生成流量记录。不保存包内容。
- 每批可附带设备编号和最近一次放行数据包的时间，仅用于更新本机设备列表，不发送到 SLS 或 Webhook。重试和乱序投递不会让时间回退。
- 出口约每 5 秒通过 `outpost.audit.sock` 发送增量或心跳。服务端按本机进程身份验证，在事务提交后确认批次，24 小时内按批次 ID 去重。安装包通过专用组 `outpost-ipc` 访问 `/run/outpost` 下的两个套接字，详见[网关部署](Gateway.md)。手动启动且未设置 `OUTPOST_GATEWAY_SOCKET_DIR` 时，出口从控制库只读加载，审计套接字位于数据库旁，权限为 0600。
- 每次移交增量前，放行明细最多保留 8192 组，每人 1024 组。拒绝明细最多保留 4096 组，每人 256 组。同一次移交中优先发送放行记录，已进入重试的批次保持原顺序。
- 超出明细配额的流量按用户、时间窗口和结果汇总，API 和 SLS 用 `0.0.0.0` 表示，控制台显示「其他目标（汇总）」。其中也包含目标地址本身为 `0.0.0.0` 的记录。汇总仍保留包数和字节数，无法还原具体目标。汇总最多保留 1024 组，无法计入汇总的新分组才会增加漏记包数。
- 传输队列和内存计数有上限。出口非正常退出或退出时超时会丢失尚未提交的增量。SQLite 已提交的队列可跨重启恢复。
- 每小时清理一次，流量汇总和未成功投递的事件保留 7 天。过期未投递数量写入服务日志。请监控磁盘、积压、重试数和出口心跳。控制台只提供本地汇总，长期留存请配置 SLS。

## 健康检查

下面三个 GET 接口无需登录，响应体为空。使用实际的服务端口。

| 路径 | 语义 |
| --- | --- |
| `/livez` | HTTP 进程能处理请求时返回 200 |
| `/readyz` | 2 秒内可读取控制台设置时返回 200，否则返回 503 |
| `/healthz` | 保留原有的健康检查路径，行为同 /readyz |

外部投递故障不会让控制台退出就绪状态。管理员可在流量审计页查看出口心跳和投递重试状态，超过 30 秒未收到心跳时显示中断。

```sh
curl -fsS http://127.0.0.1:8700/readyz
cargo build --locked -p outpost-server
python3 tests/audit.py
```

集成测试只使用临时数据库和本地接收器，无需云端凭据。
