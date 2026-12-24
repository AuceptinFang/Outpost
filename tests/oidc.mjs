// End-to-end test with an isolated ES256 issuer and the actual SQLite-backed service.
import assert from "node:assert/strict";
import { generateKeyPairSync, createHash, sign, randomUUID } from "node:crypto";
import { createServer } from "node:http";
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { once } from "node:events";
import { createInterface } from "node:readline";
const pair = () => generateKeyPairSync("ec", { namedCurve: "P-256" });
const keys = pair();
const bad = pair();
const codes = new Map();
const accessTokens = new Map();
const notifications = [];
let base;
const client = "fixture";
const secret = randomUUID();
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
const idp = createServer(async (req, res) => {
  res.setHeader("Content-Type", "application/json");
  const reply = (body) => res.end(JSON.stringify(body));
  if (req.url === "/hook" && req.method === "POST") {
    let raw = "";
    for await (const chunk of req) raw += chunk;
    notifications.push(JSON.parse(raw));
    return res.writeHead(204).end();
  }
  if (req.url === "/oidc/.well-known/openid-configuration")
    return reply({
      issuer,
      authorization_endpoint: issuer + "authorize",
      token_endpoint: issuer + "token",
      userinfo_endpoint: issuer + "userinfo",
      jwks_uri: issuer + "keys",
      response_types_supported: ["code"],
      subject_types_supported: ["public"],
      id_token_signing_alg_values_supported: ["ES256"],
      code_challenge_methods_supported: ["S256"],
    });
  if (req.url === "/oidc/userinfo" && req.method === "GET") {
    const auth = req.headers.authorization ?? "";
    const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
    const profile = accessTokens.get(token);
    if (!profile) {
      res.writeHead(401);
      return res.end();
    }
    return reply(profile);
  }
  if (req.url === "/oidc/keys")
    return reply({
      keys: [
        {
          ...keys.publicKey.export({ format: "jwk" }),
          kid: "fixture",
          alg: "ES256",
          use: "sig",
        },
      ],
    });
  if (process.env.TEST_DEVICES && req.url.startsWith("/oidc/authorize?")) {
    const params = new URL(req.url, issuer).searchParams;
    if (params.get("redirect_uri") !== base + "/auth/callback") {
      res.writeHead(400);
      return res.end();
    }
    const code = randomUUID();
    codes.set(code, { params, sub: "alice", username: "Alice" });
    res.writeHead(302, {
      Location:
        base +
        "/auth/callback?" +
        new URLSearchParams({ code, state: params.get("state") }),
    });
    return res.end();
  }
  if (req.url !== "/oidc/token" || req.method !== "POST") {
    res.writeHead(404);
    return res.end();
  }

  assert.equal(
    req.headers.authorization,
    "Basic " + Buffer.from(client + ":" + secret).toString("base64"),
  );
  let body = "";
  for await (const chunk of req) body += chunk;
  const form = new URLSearchParams(body);
  const pending = codes.get(form.get("code"));
  assert(pending);
  codes.delete(form.get("code"));
  if (pending.hold) {
    await pending.hold();
    res.writeHead(400);
    return reply({ error: "invalid_grant" });
  }
  const { params, sub, error, username, viaUserInfo } = pending;
  assert.equal(form.get("grant_type"), "authorization_code");
  assert.equal(form.get("redirect_uri"), base + "/auth/callback");
  assert.equal(
    createHash("sha256").update(form.get("code_verifier")).digest("base64url"),
    params.get("code_challenge"),
  );
  const now = Math.floor(Date.now() / 1000);
  const claims = {
    sub,
    iss: issuer,
    aud: client,
    iat: now,
    exp: now + 600,
    nonce: params.get("nonce"),
  };
  if (username && !viaUserInfo) claims.preferred_username = username;
  if (error === "expired") claims.exp = now - 120;
  if (error === "audience") claims.aud = "other";
  if (error === "issuer") claims.iss = "https://other.invalid/";
  if (error === "nonce") claims.nonce = "other";
  const data =
    b64({ alg: "ES256", kid: "fixture", typ: "JWT" }) + "." + b64(claims);
  const signature = sign("sha256", Buffer.from(data), {
    key: (error === "signature" ? bad : keys).privateKey,
    dsaEncoding: "ieee-p1363",
  });
  const accessToken = randomUUID();
  if (viaUserInfo && username) {
    accessTokens.set(accessToken, { sub, preferred_username: username });
  }
  reply({
    access_token: accessToken,
    token_type: "Bearer",
    id_token: data + "." + signature.toString("base64url"),
  });
});
idp.listen(0, "127.0.0.1");
await once(idp, "listening");
const issuer = "http://127.0.0.1:" + idp.address().port + "/oidc/";
const dir = mkdtempSync(join(tmpdir(), "outpost-sso-"));
const env = {
  ...Object.fromEntries(
    Object.entries(process.env).filter(([k]) => !k.startsWith("OUTPOST_")),
  ),
  OUTPOST_PORT: "0",
  OUTPOST_DATA_DIR: dir,
};
const binary = process.argv[2] ?? "target/debug/outpost-server";
const server = spawn(binary, [], {
  env: {
    ...env,
    OUTPOST_OIDC_CLIENT_SECRET: secret,
    OUTPOST_OIDC_CLIENT_ID: client,
    OUTPOST_OIDC_ADMIN_SUBJECTS: "admin",
    OUTPOST_TRUST_REAL_IP: process.env.TEST_DEVICES ? "0" : "1",
    OUTPOST_OIDC_ISSUER: issuer,
    OUTPOST_WEBHOOK_URL: new URL("/hook", issuer).href,
  },
});
const lines = createInterface({ input: server.stderr });
const request = (path, cookie = "", method = "GET", body, headers = {}) =>
  fetch(base + path, {
    method,
    redirect: "manual",
    headers: {
      cookie,
      "X-Outpost-Console": "1",
      "Content-Type": "application/json",
      ...headers,
    },
    body: body ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(5000),
  });
function cookie(res, name) {
  const value = res.headers
    .getSetCookie()
    .find((v) => v.startsWith(name + "="));
  assert(value && /HttpOnly/i.test(value) && /SameSite=Lax/i.test(value));
  return value.split(";")[0];
}
async function login(sub, error = "", opts = {}) {
  const start = await request("/auth/login");
  assert.equal(start.status, 303);
  const browser = cookie(start, "outpost_login");
  const setCookie = start.headers.get("set-cookie");
  assert.match(setCookie, /Path=\/auth\/callback(?:;|$)/);
  assert.match(setCookie, /Max-Age=300(?:;|$)/);
  assert(browser.length < 2048);
  const params = new URL(start.headers.get("location")).searchParams;
  assert.equal(params.get("code_challenge_method"), "S256");
  assert.equal(params.get("scope"), "openid profile");
  assert(params.get("nonce") && params.get("state"));
  const code = randomUUID();
  codes.set(code, { params, sub, error, ...opts });
  const query = new URLSearchParams({
    code,
    state: error === "state" ? "wrong" : params.get("state"),
  });
  const path = "/auth/callback?" + query;
  const invalid = await request(path);
  assert.equal(invalid.headers.get("location"), "/?auth=expired");
  if (!error) {
    const tampered = browser.replace(/=(.)/, (_, c) =>
      c === "A" ? "=B" : "=A",
    );
    const badCookie = await request(path, tampered);
    assert.equal(badCookie.headers.get("location"), "/?auth=expired");
    assert.equal(badCookie.headers.has("set-cookie"), false);
    assert(codes.has(code));
    // A delayed callback from another tab must leave this flow intact.
    const stale = await request("/auth/callback?state=older", browser);
    assert.equal(stale.headers.get("location"), "/?auth=expired");
    assert.equal(stale.headers.has("set-cookie"), false);
  }
  const cb = await request(path, browser);
  assert.equal(cb.status, 303);
  const expected =
    error === "state"
      ? "expired"
      : error === "disabled"
        ? "disabled"
        : error
          ? "failed"
          : "";
  assert.equal(
    cb.headers.get("location"),
    expected ? "/?auth=" + expected : "/",
    error || sub,
  );
  assert.equal(
    (await request(path, browser)).headers.get("location"),
    "/?auth=expired",
  );
  if (!error) return cookie(cb, "outpost_session");
}
const snapshot = async (token) => {
  const res = await request("/api/v1/console", token);
  assert.equal(res.status, 200);
  return res.json();
};
try {
  const [line] = await once(lines, "line");
  assert.match(line, /^Outpost http:/);
  base = line.split(" ")[1];
  lines.on("line", console.error);
  assert.equal((await request("/api/v1/console")).status, 401);
  assert.equal((await request("/api/v1/overview")).status, 401);
  // A run of locally initiated flows exceeds the old global burst. It
  // must neither consume a shared slot nor invalidate a separate browser.
  const early = await request("/auth/login?devices=true");
  const earlyState = new URL(early.headers.get("location")).searchParams;
  const cliParams = new URLSearchParams({
    state: randomUUID(),
    port: "52800",
    challenge: "X".repeat(43),
  });
  for (let i = 0; i < 130; i++) {
    const route = i % 2 ? "/auth/login" : "/auth/cli?" + cliParams;
    const headers = i % 3 ? { "X-Real-IP": "192.0.2.5" } : {};
    const res = await request(route, "", "GET", undefined, headers);
    assert.equal(res.status, 303);
    cookie(res, "outpost_login");
  }
  const earlyCode = randomUUID();
  codes.set(earlyCode, { params: earlyState, sub: "alice" });
  const earlyPath =
    "/auth/callback?" +
    new URLSearchParams({
      code: earlyCode,
      state: earlyState.get("state"),
    });
  const retry = () => request(earlyPath, cookie(early, "outpost_login"));
  const race = await Promise.all([retry(), retry()]);
  assert.deepEqual(race.map((r) => r.headers.get("location")).sort(), [
    "/#/devices",
    "/?auth=expired",
  ]);
  assert(!codes.has(earlyCode));

  // Hold the mock token endpoint open. A busy callback should fail fast,
  // leave the flow unconsumed and allow a retry once a slot is free.
  const hold = Promise.withResolvers();
  let waiting = 0;
  const pending = Array.from({ length: 16 }, async () => {
    const login = await request("/auth/login");
    const params = new URL(login.headers.get("location")).searchParams;
    const code = randomUUID();
    codes.set(code, {
      hold: () => {
        waiting++;
        return hold.promise;
      },
    });
    const query = new URLSearchParams({ code, state: params.get("state") });
    return request("/auth/callback?" + query, cookie(login, "outpost_login"));
  });
  const pair = await request("/auth/login?pair=1234-ABCD-5678");
  const pairParams = new URL(pair.headers.get("location")).searchParams;
  const pairCode = randomUUID();
  codes.set(pairCode, { params: pairParams, sub: "alice" });
  const pairCallback = () =>
    request(
      "/auth/callback?" +
        new URLSearchParams({ code: pairCode, state: pairParams.get("state") }),
      cookie(pair, "outpost_login"),
    );
  try {
    for (let n = 0; waiting < 16 && n < 200; n++)
      await new Promise((resolve) => setTimeout(resolve, 10));
    assert.equal(waiting, 16);
    const busy = await pairCallback();
    assert.equal(busy.status, 503);
    assert.equal(busy.headers.get("retry-after"), "1");
    assert(!busy.headers.has("set-cookie"));
    assert(codes.has(pairCode));
    assert.equal((await request("/auth/login")).status, 303);
  } finally {
    hold.resolve();
    await Promise.all(pending);
  }
  assert.equal(
    (await pairCallback()).headers.get("location"),
    "/#/devices?code=1234ABCD5678",
  );
  for (const err of [
    "state",
    "nonce",
    "expired",
    "issuer",
    "audience",
    "signature",
  ])
    await login("other", err);
  let alice = await login("alice", "", { username: "Alice" });
  const admin = await login("admin", "", {
    username: "Admin",
    viaUserInfo: true,
  });
  assert.equal((await request("/api/v1/audit")).status, 401);
  assert.equal((await request("/api/v1/audit", alice)).status, 403);
  assert.equal((await request("/api/v1/audit", admin)).status, 200);
  const user = await snapshot(alice);
  assert.equal(user.viewer.admin, false);
  assert.equal(user.viewer.username, "Alice");
  assert.equal(user.users.length, 1);
  assert.equal(user.users[0].subject, "alice");
  assert.equal(user.users[0].username, "Alice");
  assert.equal((await request("/api/v1/overview", alice)).status, 403);
  assert.equal(
    (await request("/api/v1/settings", alice, "PUT", user.settings)).status,
    403,
  );
  assert.equal(
    (
      await request("/api/v1/console", alice, "GET", undefined, {
        Origin: "https://other.invalid",
      })
    ).status,
    403,
  );
  const submit = await request("/api/v1/applications", alice, "POST", {
    targets: "192.0.2.0/24",
    reason: "review",
    hours: 1,
    accepted_version: "v1",
  });
  assert.equal(submit.status, 204);
  // Two distinct subjects may share the same non-unique username.
  const other = await login("bob", "", { username: "Alice" });
  assert.deepEqual((await snapshot(other)).applications, []);
  const all = await snapshot(admin);
  assert.equal(all.users.length, 3);
  assert.equal(all.viewer.admin, true);
  assert.equal(all.viewer.username, "Admin");
  assert.equal(all.applications[0].user_id, user.viewer.id);
  assert.equal(all.events[0].actor_id, user.viewer.id);
  assert.deepEqual((await snapshot(alice)).events, []);
  // Retired control endpoints and bearer credentials must stay unusable.
  assert(!("agent_tokens" in all));
  assert(!("agent" in all.viewer));
  for (const path of ["/api/v1/agent-tokens", "/api/v1/agent-tokens/revoke"]) {
    assert.equal((await request(path, admin, "POST")).status, 404);
  }
  for (const cookie of ["", alice, admin]) {
    const old = { Authorization: "Bearer op_retired" };
    assert.equal(
      (await request("/api/v1/console", cookie, "GET", undefined, old)).status,
      401,
    );
    assert.equal(
      (await request("/api/v1/settings", cookie, "PUT", all.settings, old))
        .status,
      401,
    );
  }
  {
    const grantForCli = async () => {
      const verifier = randomUUID() + randomUUID();
      const challenge = createHash("sha256")
        .update(verifier)
        .digest("base64url");
      const query = new URLSearchParams({
        port: "52800",
        state: randomUUID(),
        challenge,
      });
      const redirect = await request("/auth/cli?" + query, admin);
      const grant = new URL(redirect.headers.get("location")).searchParams.get(
        "grant",
      );
      assert(grant);
      return { grant, verifier };
    };
    const register = (auth, key) =>
      request(
        "/api/v1/client/register",
        "",
        "POST",
        {
          ...auth,
          name: "test-cli",
          platform: "linux",
          public_key: Buffer.alloc(32, key).toString("base64"),
        },
        { "X-Real-IP": "192.0.2.5" },
      );
    const first = await grantForCli();
    assert.equal((await register(first, 10)).status, 200);
    const second = await grantForCli();
    assert.equal((await register(second, 10)).status, 409);
    const pending = await (await register({}, 13)).json();
    assert.equal((await register(second, 13)).status, 409);
    const preview = await request("/api/v1/devices/preview", admin, "POST", {
      code: pending.code,
    });
    assert.equal(preview.status, 200);
    // A failed transaction does not discard the pending CLI grant.
    assert.equal((await register(second, 11)).status, 200);
    assert.equal((await register(second, 12)).status, 401);
  }
  if (process.env.TEST_DEVICES) {
    const { testDevices } = await import("../web/tests/devices.mjs");
    await testDevices({
      base,
      binary,
      env,
      dir,
      request,
      snapshot,
      admin,
      other,
      alice,
      userId: user.viewer.id,
    });
    alice = await login("alice");
  }
  const revoke = "/api/v1/applications/" + all.applications[0].id + "/revoke";
  assert.equal((await request(revoke, other, "POST")).status, 409);
  assert.equal((await request(revoke, admin, "POST")).status, 204);
  assert.equal((await request(revoke, admin, "POST")).status, 409);
  assert.equal((await request(revoke, alice, "POST")).status, 409);
  const ruleId = all.applications[0].id;
  const ownerView = await snapshot(alice);
  assert(ownerView.applications.find((r) => r.id === ruleId).invalidated_at);
  const actions = (await snapshot(admin)).events.filter(
    (e) => e.action === "revoked" && e.object_id === ruleId,
  );
  assert.equal(actions.length, 1);
  assert.equal(actions[0].actor_id, all.viewer.id);
  const revoked = () =>
    notifications.find(
      (e) => e.event === "application.revoked" && e.application_id === ruleId,
    );
  for (let i = 0; !revoked() && i < 50; i++)
    await new Promise((resolve) => setTimeout(resolve, 100));
  assert.equal(revoked()?.actor_id, all.viewer.id);
  assert.equal(revoked().user_id, user.viewer.id);
  assert.equal(revoked().subject, "alice");
  assert.equal(revoked().username, "Alice");
  const status = (token, id, disabled) =>
    request("/api/v1/users/" + id + "/status", token, "PUT", { disabled });
  assert.equal((await status(admin, all.viewer.id, true)).status, 403);
  assert.equal((await status(other, user.viewer.id, true)).status, 403);
  assert.equal((await status(admin, user.viewer.id, true)).status, 204);
  assert.equal((await request("/api/v1/console", alice)).status, 401);
  await login("alice", "disabled");
  assert.equal((await status(admin, user.viewer.id, false)).status, 204);
  assert.equal((await request("/api/v1/console", alice)).status, 401);
  // Changing username at the IdP updates the display name while preserving identity.
  const again = await login("alice", "", { username: "alice-renamed" });
  const renamed = await snapshot(again);
  assert.equal(renamed.viewer.id, user.viewer.id);
  assert.equal(renamed.viewer.subject, "alice");
  assert.equal(renamed.viewer.username, "alice-renamed");
  assert.equal((await request("/auth/logout", again, "POST")).status, 204);
  assert.equal((await request("/api/v1/console", again)).status, 401);
  const exit = once(server, "exit");
  server.kill("SIGINT");
  await exit;
  const local = spawnSync(binary, [], {
    env,
    timeout: 4000,
    encoding: "utf8",
  });
  assert.match(local.stderr, /requires OIDC/);
  console.log(
    "OIDC ES256 + PKCE, replay protection, permissions, disable, logout and mode lock passed",
  );
} finally {
  if (server.exitCode === null) server.kill();
  idp.close();
  rmSync(dir, { recursive: true, force: true });
}
