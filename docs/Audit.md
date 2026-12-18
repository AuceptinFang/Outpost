# 报备通知和流量审计

服务端和出口应使用同一版本、同一台主机、同一个 SQLite 文件。先备份数据库，再更新服务端和出口。服务端启动时执行迁移。未设置外部目标时，本地流量审计和操作记录仍可用，不发送网络通知。启用目标后只投递新事件，旧报备不会自动重放。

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

公网和内网目标均需 HTTPS，只有本机回环 IP 允许 HTTP。服务不会跟随重定向。配置不完整、文件缺失或目标地址无效会导致启动失败。不要把含凭据的 URL 和密钥写进仓库、浏览器或客户端。给 SLS 写入身份分配目标 Logstore 的最小写权限。报备原因、账号标识与访问目标属于敏感数据，请限制接收端访问和保留时间。

## 投递语义

| 事件 | 目的地 | 内容 |
| --- | --- | --- |
| `application.submitted` | Webhook、SLS | 提交时的报备快照 |
| `application.revoked` | Webhook、SLS | 手动撤销后的快照，包含撤销时间 |
| `traffic.delta` | SLS | 每批新增加的双向包数和 IP 字节数 |

报备快照包含 `event_id`、`event`、`occurred_at`、`application_id`、`actor_id`、`user_id`、`subject`、`targets`、`hosts`、`reason`、`agreement_version`、`submitted_at`、`expires_at` 和 `invalidated_at`。`actor_id` 是操作人，`user_id` 和 `subject` 始终指提交人。管理员代撤时，这两个用户 ID 不同。时间使用 Unix 秒。域名保存在 hosts，实际授权的网段和解析结果保存在 targets。自然过期由 expires_at 表示。

Webhook 向配置的地址 POST JSON，每个事件一个请求。接收端用 `Idempotency-Key` 去重，返回 2xx 表示成功。建议配置签名密钥。接收端按以下步骤验签。

1. 读取 `X-Outpost-Timestamp`，校验与本机时间的差值。
2. 将时间戳原文、一个英文句点和原始 JSON 字节依次拼接，用共享密钥计算 HMAC-SHA256。
3. 把结果的小写十六进制字符串加上 `sha256=` 前缀，与 `X-Outpost-Signature` 做恒定时间比较。

SLS 使用 [PutLogs](https://www.alibabacloud.com/help/en/sls/developer-reference/api-sls-2020-12-30-putlogs) 的负载均衡写入路径，使用阿里云 Rust SDK 的 Protobuf 编码、签名组件和 LZ4 块压缩。Source 为 `outpost`，Topic 为 `audit`。日志时间是投递时间，事件时间以 occurred_at 或 window_start 为准。Logstore 中为需要检索的字段配置索引，包数、字节数和时间字段建议使用 long。先按 event_id 去重，再按以下维度累加 packets 和 bytes，避免重试导致重复统计。

```text
window_start, window_seconds, user_id, dest_ip, action
```

报备和待投递事件在同一个 SQLite 事务中提交。两个目的地独立重试，延时从 1 秒递增到最多 5 分钟，单次请求超时 8 秒。远端成功后本地未收到响应可能导致重复投递，失败重试也可能改变到达顺序。保留期内会持续尝试，成功后删除对应队列项。更换接收端前请确认已清空旧队列，避免积压数据送往新目标。

## 流量和权限

管理员进入「流量审计」可按用户、目标 IPv4 和放行或拒绝筛选，显示最近更新的 200 个分组。管理员身份由 `OUTPOST_OIDC_ADMIN_SUBJECTS` 指定。普通账号和 Agent 口令无权查看。管理员 API 为 `GET /api/v1/audit`，可选参数为 `user_id`、`dest_ip`、`action=allow|deny`。API 沿用控制台会话和请求头要求。管理操作记录仍在「操作记录」。

- 在「设置」调整流量审计窗口，默认 20 分钟，范围 1 到 1440 分钟。UTC 时间按窗口对齐，变更后的计数独立分组。
- 只记录已认证设备可归属的 IPv4 策略判定。回程按远端 IP 计入同一组。放行代表策略决定，不保证对端已收到。未知 Peer、无效报文、客户端本地拦截和出口未收到的访问不会生成流量记录。不保存包内容。
- 出口约每 5 秒通过数据库旁的 `outpost.audit.sock` 发送增量或心跳。服务端按本机进程身份验证，在事务提交后确认批次，24 小时内按批次 ID 去重。出口保留对控制库的只读访问。两进程需要能访问同一 Unix socket，出口使用 root 或服务端同一 UID。
- 传输队列和内存计数有上限。服务端长时间不可达时，待汇总的新键超过 8192 会漏记，恢复后可以查看漏记包数。出口非正常退出或退出时超时会丢失尚未提交的增量。SQLite 已提交的队列可跨重启恢复。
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
