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
      jwks_uri: issuer + "keys",
      response_types_supported: ["code"],
      subject_types_supported: ["public"],
      id_token_signing_alg_values_supported: ["ES256"],
      code_challenge_methods_supported: ["S256"],
    });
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
    codes.set(code, { params, sub: "alice" });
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
  const { params, sub, error } = pending;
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
  reply({
    access_token: randomUUID(),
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
async function login(sub, error = "") {
  const start = await request("/auth/login");
  assert.equal(start.status, 303);
  const browser = cookie(start, "outpost_login");
  const params = new URL(start.headers.get("location")).searchParams;
  assert.equal(params.get("code_challenge_method"), "S256");
  assert.equal(params.get("scope"), "openid");
  assert(params.get("nonce") && params.get("state"));
  const code = randomUUID();
  codes.set(code, { params, sub, error });
  const query = new URLSearchParams({
    code,
    state: error === "state" ? "wrong" : params.get("state"),
  });
  const path = "/auth/callback?" + query;
  const invalid = await request(path);
  assert.equal(invalid.headers.get("location"), "/?auth=expired");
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
  for (const err of [
    "state",
    "nonce",
    "expired",
    "issuer",
    "audience",
    "signature",
  ])
    await login("other", err);
  let alice = await login("alice");
  const admin = await login("admin");
  assert.equal((await request("/api/v1/audit")).status, 401);
  assert.equal((await request("/api/v1/audit", alice)).status, 403);
  assert.equal((await request("/api/v1/audit", admin)).status, 200);
  const user = await snapshot(alice);
  assert.equal(user.viewer.admin, false);
  assert.equal(user.users.length, 1);
  assert.equal(user.users[0].subject, "alice");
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
  const other = await login("bob");
  assert.deepEqual((await snapshot(other)).applications, []);
  const all = await snapshot(admin);
  assert.equal(all.users.length, 3);
  assert.equal(all.viewer.admin, true);
  assert.equal(all.applications[0].user_id, user.viewer.id);
  assert.equal(all.events[0].actor_id, user.viewer.id);
  assert.deepEqual((await snapshot(alice)).events, []);
  // Agent tokens act as their owner, on route rules only.
  const bearer = (token) => ({ Authorization: "Bearer " + token });
  const issue = async (session) => {
    const res = await request("/api/v1/agent-tokens", session, "POST");
    assert.equal(res.status, 200);
    return res.json();
  };
  const issued = await issue(alice);
  assert.match(issued.token, /^op_[A-Za-z0-9_-]{43}$/);
  assert(issued.expires_at > Date.now() / 1000 + 7 * 3600);
  const agent = (path, method = "GET", body, token = issued.token) =>
    request(path, "", method, body, bearer(token));
  const view = await (await agent("/api/v1/console")).json();
  assert.equal(view.viewer.agent, true);
  assert.equal(view.viewer.id, user.viewer.id);
  assert.equal(view.agent_tokens, 1);
  // A correct agreement version never grants an agent the right to consent.
  const proposal = {
    targets: "198.51.100.0/24",
    reason: "owner-confirmed",
    hours: 1,
    accepted_version: view.agreement,
  };
  assert.equal(
    (await agent("/api/v1/applications", "POST", proposal)).status,
    403,
  );
  assert.deepEqual((await snapshot(alice)).applications, view.applications);
  assert.equal(
    (await request("/api/v1/applications", alice, "POST", proposal)).status,
    204,
  );
  const added = (await (await agent("/api/v1/console")).json()).applications[0];
  assert.equal(added.reason, proposal.reason);
  assert.equal(added.user_id, user.viewer.id);
  assert.equal(
    (await agent("/api/v1/applications/" + added.id + "/revoke", "POST"))
      .status,
    204,
  );
  for (const [path, method, body] of [
    ["/api/v1/settings", "PUT", user.settings],
    ["/api/v1/agent-tokens", "POST"],
    ["/api/v1/agent-tokens/revoke", "POST"],
    ["/api/v1/overview", "GET"],
  ])
    assert.equal((await agent(path, method, body)).status, 403, path);
  const wrong = await agent("/api/v1/console", "GET", undefined, "op_wrong");
  assert.equal(wrong.status, 401);
  assert.equal(await wrong.text(), "tokenInvalid");
  // An administrator's token may also change the settings, and nothing more.
  const elevated = (await issue(admin)).token;
  const adminView = await (
    await agent("/api/v1/console", "GET", undefined, elevated)
  ).json();
  assert.equal(adminView.viewer.admin, true);
  assert.equal(adminView.viewer.agent, true);
  assert.equal(
    (await agent("/api/v1/applications", "POST", proposal, elevated)).status,
    403,
  );
  assert.deepEqual(
    (await snapshot(admin)).applications,
    adminView.applications,
  );
  assert.equal(
    (await agent("/api/v1/settings", "PUT", adminView.settings, elevated))
      .status,
    204,
  );
  for (const [path, method, body] of [
    ["/api/v1/users/" + user.viewer.id + "/status", "PUT", { disabled: true }],
    ["/api/v1/agent-tokens", "POST"],
    ["/api/v1/overview", "GET"],
  ])
    assert.equal((await agent(path, method, body, elevated)).status, 403, path);
  assert.equal(
    (await request("/api/v1/agent-tokens/revoke", alice, "POST")).status,
    204,
  );
  assert.equal((await agent("/api/v1/console")).status, 401);
  assert.equal(
    (await agent("/api/v1/console", "GET", undefined, elevated)).status,
    200,
  );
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
  assert.equal((await agent(revoke, "POST", undefined, elevated)).status, 409);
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
  const status = (token, id, disabled) =>
    request("/api/v1/users/" + id + "/status", token, "PUT", { disabled });
  assert.equal((await status(admin, all.viewer.id, true)).status, 403);
  assert.equal((await status(other, user.viewer.id, true)).status, 403);
  const late = (await issue(alice)).token;
  assert.equal((await status(admin, user.viewer.id, true)).status, 204);
  assert.equal((await request("/api/v1/console", alice)).status, 401);
  assert.equal(
    (await agent("/api/v1/console", "GET", undefined, late)).status,
    401,
  );
  await login("alice", "disabled");
  assert.equal((await status(admin, user.viewer.id, false)).status, 204);
  assert.equal((await request("/api/v1/console", alice)).status, 401);
  const again = await login("alice");
  assert.equal((await snapshot(again)).viewer.id, user.viewer.id);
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
