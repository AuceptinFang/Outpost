# Outpost 服务端登录与验收

浏览器访问由 outpost-server 提供的报备页。普通用户可以提交、查看和撤销自己的报备。管理员可在「全部规则」查看和撤销其他用户的有效报备，也能查看管理操作、修改设置、禁用或恢复其他 SSO 用户。撤销后，操作记录保留实际操作人，在线设备通过 SSE 收到策略版本变化并重新同步。桌面客户端通过浏览器确认身份并同步配置，详见[设备配对与配置同步](Devices.md)。

启用 OIDC 后，控制台操作需要网页登录会话。用户须在页面核对报备信息并勾选协议。本机开发模式没有身份认证，无法区分本机程序与操作人。

## 运行

在仓库根目录构建。真实登录需要 SSO 应用允许回调地址 `http://127.0.0.1:8700/auth/callback`。密钥文件只允许服务账号读取。

```sh
pnpm --filter @outpost/web build
cargo build --locked -p outpost-server --features embed-web
OUTPOST_OIDC_CLIENT_SECRET_FILE="$HOME/.config/outpost/oidc.secret" \
  OUTPOST_DATA_DIR="$HOME/.local/share/outpost" target/debug/outpost-server
```

| 变量 | 用途及默认值 |
| --- | --- |
| OUTPOST_OIDC_ISSUER | `https://sso.buptmerak.cn/application/o/proxy-test/`，须与发现文档完全一致 |
| OUTPOST_OIDC_CLIENT_ID | `proxy_test` |
| OUTPOST_OIDC_CLIENT_SECRET_FILE | 服务端密钥文件。与 `OUTPOST_OIDC_CLIENT_SECRET` 环境变量二选一 |
| OUTPOST_OIDC_ORIGIN | 默认 `http://127.0.0.1:8700`，随 OUTPOST_PORT 调整。使用 Vite 时填浏览器访问的实际源，末尾不带斜杠 |
| OUTPOST_OIDC_ADMIN_SUBJECTS | 逗号分隔的管理员 sub，默认为空。登录后点击顶栏账号查看身份标识，修改名单后重启服务 |

服务仍只监听回环地址。采用 HTTPS 反向代理时，设置公开的 HTTPS 源，在 SSO 登记同源的 `/auth/callback`，保留 Host，避免记录回调查询串。请为 SSE 策略监听关闭响应缓冲，并将读取超时设为 30 秒以上。不要把本机管理员模式暴露到网络。未设置任何 OUTPOST_OIDC_ 变量时，未启用过 SSO 的数据库保留本机开发模式。首次成功加载 OIDC 配置后，数据库绑定 issuer 和 client ID，后续缺配置或身份源不一致会阻止启动。建议使用独立数据目录。

反向代理最小参考（Caddy）：

```caddyfile
outpost.example.org {
    reverse_proxy 127.0.0.1:8700
}
```

Nginx 需显式保留 `Host` 并放宽读取超时，同时避免将回调查询串写入访问日志：

```nginx
location = /api/v1/client/watch {
    proxy_pass http://127.0.0.1:8700;
    proxy_set_header Host $host;
    proxy_buffering off;
    proxy_read_timeout 60s;
}
location / {
    proxy_pass http://127.0.0.1:8700;
    proxy_set_header Host $host;
    proxy_read_timeout 60s;
}
location = /auth/callback {
    access_log off;
    proxy_pass http://127.0.0.1:8700;
    proxy_set_header Host $host;
}
```

## 登录和配对限流

`/auth/login` 和需要跳转 SSO 的 `/auth/cli` 在浏览器中保存临时登录信息，不在服务端分配待登录名额。发起登录不消耗全站或来源 IP 的配额。已有有效网页登录会话时，CLI 仍可直接获取短期授权。

每个进程同时最多向身份提供方发起 16 个换票请求。名额已满时，`/auth/callback` 返回 HTTP 503 和 `Retry-After: 1`，保留当前流程。稍后可刷新回调页面重试。若授权码或登录 Cookie 已过期，需重新登录。请在反向代理按实际负载设置连接、请求大小和流量保护，并监控换票耗时与 503 响应。登录请求仍然消耗 CPU、网络和临时内存。

申请设备配对码（`/api/v1/client/register`）保留独立的进程总额度，允许突发 128 次，每 80 毫秒恢复一次。配对码有效期为 5 分钟，同一公钥重复申请会返回 409，已有配对码继续有效。容量紧张时新申请可能收到 429。已通过浏览器授权的 CLI 直接注册不使用配对名额。

`OUTPOST_TRUST_REAL_IP=1` 仅为配对申请增加来源 IP 限制，每个地址允许突发 16 次，每 2 秒恢复一次。启用后配对申请缺少有效的 `X-Real-IP` 会收到 400。默认关闭。仅当后端只接受可信反代的请求，且反代覆盖客户端传入的同名请求头时才应开启。修改 `server.env` 后重启服务。

直接面对客户端的 Nginx 可在转发注册请求的 location 中加入 `proxy_set_header X-Real-IP $remote_addr;`，Caddy 可在 reverse_proxy 中加入 `header_up X-Real-IP {remote_host}`。多层代理需要先配置可信上游，确保地址来自实际客户端。

## 会话

使用授权码、PKCE S256、state 和 nonce，请求 `openid profile` 范围。服务启动时加载发现文档及 JWKS，ES256 签名密钥轮换后需要重启。身份键为 issuer 与 sub（不可变唯一标识），界面展示优先使用 `preferred_username`（依次回退到 `nickname`、`name` 与 UserInfo 端点，均缺失时显示 sub），每次登录时尝试刷新，未获取到时保留上次结果。

临时登录 Cookie 使用进程启动时随机生成的密钥加密并验证完整性，保存 state、nonce、PKCE verifier、登录后去向和过期时间。Cookie 的路径为 `/auth/callback`，有效期 5 分钟。回调校验 Cookie、state 和过期时间。旧标签页的回调无法清除新登录的 Cookie。服务重启后需要重新发起尚未完成的登录。多进程部署时，登录入口和回调需路由到同一进程。

换票前将已消费流程的摘要和过期时间写入进程内防重放缓存，最多 8192 条，满时淘汰最早过期的记录。淘汰后本地无法再识别该条重放，身份提供方仍须执行授权码单次使用校验。已发起换票但失败时，需重新开始登录。

CLI 授权码有效期为 60 秒，单账号最多 8 个，进程最多 4096 个。注册过程中保留原授权名额，提交成功后消费。注册失败可在有效期内重试。签发新授权码时优先淘汰最早的空闲记录，正在注册的授权码不会被挤掉。

登录成功后浏览器使用随机会话 Cookie。两种 Cookie 均设有 HttpOnly、SameSite=Lax，HTTPS 下带 Secure。数据库仅保存会话摘要，最长 8 小时且不超过 ID Token 的有效期。退出只结束当前 Outpost 会话。账号禁用会清除此账号的全部控制台会话，恢复后须重新登录。账号禁用同时撤销全部已绑定设备的同步凭据，出口在下次策略刷新时（约 1 秒内）会驱逐该账号设备的 WireGuard 会话并双向断流。

## 验收

构建后运行 `node tests/oidc.mjs`。测试使用临时数据库、临时 ES256 签名密钥和本机 OIDC 服务，覆盖回调、重放、防越权、撤销、账号禁用、退出与配置缺失。浏览器测试 `node web/tests/console.mjs` 和 `node web/tests/oidc.mjs` 分别验证本机模式及模拟 OIDC API 下的角色界面，可通过 CHROME 指定 Chromium 可执行文件。

真实 SSO 另行验收。登录后需返回报备页，提交报备后重新登录仍能看到本人的记录。普通用户不能看到其他账号的记录。可在另一浏览器中使用已配置的管理员账号禁用该用户，原浏览器下一次请求应要求重新登录，恢复账号后原会话仍不可用。
