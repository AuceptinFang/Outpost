# Outpost · Agent 说明

Outpost 是网络访问的登记和审计控制台：用户登记要访问的公网目标、用途和有效期（路由规则），有效期内网关按规则转发该用户设备的访问并记录。接口里路由规则叫 `application`。

## 必须遵守

1. 保存规则前，把目标、用途、时长列给用户，用户确认后再保存。`accepted_version` 表示用户本人同意访问被记录，只在用户确认后填写。
2. 保存被拒绝时，把错误码对应的原因告诉用户，由用户决定怎么改。
3. 撤销规则前先问用户。
4. 只调用本说明里的接口和命令。

## 接口

用户给的访问口令存在 `~/.outpost/token`，只用于这个服务。本机模式不需要口令，去掉 `-H "$T"`。

```sh
H='X-Outpost-Console: 1'
T="Authorization: Bearer $(cat ~/.outpost/token)"
curl -sS -w '\n%{http_code}\n' -H "$H" -H "$T" "$BASE/api/v1/console"
curl -sS -w '\n%{http_code}\n' -H "$H" -H "$T" -H 'Content-Type: application/json' -X POST "$BASE/api/v1/applications" \
  -d '{"targets": "192.0.2.0/24, 203.0.113.5, example.com", "reason": "工单 #1234 的网站访问", "hours": 4, "accepted_version": "v1"}'
curl -sS -w '\n%{http_code}\n' -H "$H" -H "$T" -X POST "$BASE/api/v1/applications/<id>/revoke"
```

最后一行是 HTTP 状态码。写操作成功返回 204，失败时响应体是错误码。时间都是 Unix 秒。

- 快照：`now`、`agreement`（填进 `accepted_version`）、`settings.max_hours`、`applications[]`（`id`、`targets`、`hosts`、`reason` 即用途、`expires_at`、`invalidated_at`）。`invalidated_at` 非空为已撤销，`expires_at <= now` 为已过期，其余有效。
- `targets`：逗号分隔的公网 IPv4 网段（/24 至 /32，写起始地址）、IPv4 地址或域名。域名保存时解析一次，只保留 IPv4 地址。
- `reason` 1 至 500 字，`hours` 1 至 `max_hours`。规则保存后不能修改，可以撤销后重新添加。

| 错误码                          | 原因                                                                 |
| ------------------------------- | -------------------------------------------------------------------- |
| `invalidCidr`                   | 目标格式不对，或不是公网 IPv4（不支持 IPv6、私网和 `100.64.0.0/10`） |
| `unresolvedHost`                | 域名没有 IPv4 地址，或解析超时                                       |
| `privateHost`                   | 域名解析到了非公网地址                                               |
| `invalidReason`、`invalidHours` | 用途或时长超出范围                                                   |
| `agreementRequired`             | `accepted_version` 与 `agreement` 不一致                             |
| `stale`                         | 记录已变，重新读快照                                                 |
| `forbidden`                     | 缺少请求头，或口令不能调用这个接口                                   |
| `tokenInvalid`                  | 口令无效或已过期，请用户重新复制提示词                               |
| `loginRequired`                 | 服务启用了登录，请求没有带口令                                       |

## 客户端

`outpost-client` 在用户电脑上运行，命令都支持 `--json`。找不到这个程序时问用户。

- `status`：设备状态和 `config.scopes`（当前有效的规则目标）。
- `sync` 立即同步，`down` 暂停。
- `install`（需要管理员权限）、`up --server <控制台网址>`（配对）、`logout`（注销本设备）请用户自己运行。配对码由用户在网页「设备 → 添加设备」里输入。
