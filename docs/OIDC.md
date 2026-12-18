# Outpost 服务端登录与验收

浏览器访问由 outpost-server 提供的报备页。普通用户可以提交、查看和撤销自己的报备。管理员可在「全部规则」查看和撤销其他用户的有效报备，也能查看管理操作、修改设置、禁用或恢复其他 SSO 用户。撤销后，操作记录保留实际操作人，在线设备通过 SSE 收到策略版本变化并重新同步。桌面客户端通过浏览器确认身份并同步配置，详见[设备配对与配置同步](Devices.md)。

Agent 口令只能查看控制台、撤销口令所属用户自己的规则。管理员口令还可修改设置。所有口令（包括此前签发的口令）提交报备都会收到 HTTP 403。Agent 可提供预填链接，用户须在登录后的网页核对目标、用途和有效时长，亲自勾选协议并保存。链接中的内容可能保留在浏览器历史里，请避免写入敏感信息。本机开发模式没有身份认证，无法区分本机程序与操作人。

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

## 会话

使用授权码、PKCE S256、state 和 nonce。登录请求绑定浏览器，5 分钟内有效且只能使用一次。服务启动时加载发现文档及 JWKS，ES256 签名密钥轮换后需要重启。身份键为 issuer 与 sub。浏览器只持有 HttpOnly、SameSite=Lax 的随机会话 Cookie，HTTPS 下带 Secure。数据库仅保存会话摘要，最长 8 小时且不超过 ID Token 的有效期。退出只结束当前 Outpost 会话。账号禁用会清除此账号的全部控制台会话，恢复后须重新登录。账号禁用同时撤销全部已绑定设备的同步凭据，出口在下次策略刷新时（约 1 秒内）会驱逐该账号设备的 WireGuard 会话并双向断流。

## 验收

构建后运行 `node tests/oidc.mjs`。测试使用临时数据库、临时 ES256 签名密钥和本机 OIDC 服务，覆盖回调、重放、防越权、撤销、账号禁用、退出与配置缺失。浏览器测试 `node web/tests/console.mjs` 和 `node web/tests/oidc.mjs` 分别验证本机模式及模拟 OIDC API 下的角色界面，可通过 CHROME 指定 Chromium 可执行文件。

真实 SSO 另行验收。登录后需返回报备页，提交报备后重新登录仍能看到本人的记录。普通用户不能看到其他账号的记录。可在另一浏览器中使用已配置的管理员账号禁用该用户，原浏览器下一次请求应要求重新登录，恢复账号后原会话仍不可用。
