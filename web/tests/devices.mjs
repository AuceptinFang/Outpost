// Called by tests/oidc.mjs with a fresh test database and a local signing service.
import { once } from "node:events";
import { createServer, request as forward } from "node:http";
import { chromium } from "playwright-core";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { join, dirname } from "node:path";
import { statSync } from "node:fs";
import { setTimeout as delay } from "node:timers/promises";
const exec = promisify(execFile);

export async function testDevices({
  base,
  binary,
  env,
  dir,
  request,
  snapshot,
  admin,
  other,
  alice,
  userId,
}) {
  const state = join(dir, "test-client");
  const cli = async (...args) => {
    const result = await exec(
      join(dirname(binary), "outpost-client"),
      [...args, "--json"],
      {
        env: { ...env, OUTPOST_CLIENT_DIR: state },
        timeout: 15000,
      },
    );
    return JSON.parse(result.stdout);
  };
  async function waitFor(check, timeout = 8000) {
    const start = performance.now();
    while (performance.now() - start < timeout) {
      const status = await cli("status");
      if (check(status) && performance.now() - start < timeout) return status;
      await delay(160);
    }
    throw Error(`daemon state did not converge within ${timeout} ms`);
  }
  const browser = await chromium.launch({ executablePath: process.env.CHROME });
  const page = await browser.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(e));
  page.setDefaultTimeout(6000);
  const button = (name) => page.getByRole("button", { name, exact: true });
  const settings = (body) => request("/api/v1/settings", admin, "PUT", body);
  // Count real daemon requests and allow a controlled disconnect without
  // adding test hooks to the server or exposing device credentials.
  let watches = 0;
  let syncs = 0;
  let heartbeats = 0;
  let stream;
  let upstreamStream;
  let halfOpen;
  const proxy = createServer((req, res) => {
    if (req.url === "/api/v1/client/watch") {
      watches++;
      stream = res;
    }
    if (req.url === "/api/v1/client/sync") syncs++;
    if (req.url === "/api/v1/client/heartbeat") heartbeats++;
    const upstream = forward(
      base + req.url,
      { method: req.method, headers: req.headers },
      (reply) => {
        if (req.url === "/api/v1/client/watch") upstreamStream = reply;
        res.writeHead(reply.statusCode, reply.headers);
        reply.pipe(res);
      },
    );
    upstream.on("error", () => res.destroy());
    res.on("close", () => {
      if (res !== halfOpen) upstream.destroy();
    });
    req.pipe(upstream);
  });
  proxy.listen(0, "127.0.0.1");
  await once(proxy, "listening");
  const deviceBase = "http://127.0.0.1:" + proxy.address().port;
  try {
    const opts = (await snapshot(admin)).settings;
    const gateway_public_key = Buffer.alloc(32, 7).toString("base64");
    const gateway_endpoint = "gateway.example:51820";
    assert.equal((await settings({ ...opts, gateway_endpoint })).status, 400);
    assert.equal(
      (
        await settings({
          ...opts,
          gateway_endpoint,
          gateway_public_key,
        })
      ).status,
      204,
    );
    const up = await cli("up", "--server", deviceBase, "--name", "test-laptop");
    assert.equal(up.state, "pending");
    assert(!("token" in up || "secret" in up));
    assert.equal((await cli("sync")).state, "pending");
    if (process.platform !== "win32") {
      assert.equal(statSync(state).mode & 0o077, 0);
      assert.equal(statSync(join(state, "device.json")).mode & 0o077, 0);
    }
    const confirm = { code: up.pairing_code, public_key: up.public_key };
    assert.equal(
      (await request("/api/v1/devices/approve", "", "POST", confirm)).status,
      401,
    );
    assert.equal(
      (
        await request("/api/v1/devices/approve", alice, "POST", {
          ...confirm,
          public_key: gateway_public_key,
        })
      ).status,
      409,
    );
    await page.goto(base + "/#/devices");
    await page.getByText("使用统一身份认证登录").click();
    await button("添加设备").click();
    await page
      .getByLabel("配对码")
      .fill(up.pairing_code.match(/.{4}/g).join("-"));
    await button("核对设备").click();
    await page.getByText(up.public_key).waitFor();
    await button("确认绑定").click();
    await page.locator("tbody").getByText("test-laptop").waitFor();
    const device = (await waitFor((s) => s.state === "synced")).config;
    assert.equal(device.subject, "alice");
    assert.equal(device.username, "Alice");
    assert.deepEqual(device.gateway, {
      endpoint: gateway_endpoint,
      public_key: gateway_public_key,
    });
    assert(!("sync_seconds" in device));
    assert.deepEqual(
      device.scopes.map((s) => s.cidr),
      ["192.0.2.0/24"],
    );
    assert.equal(
      (await request("/api/v1/devices/approve", alice, "POST", confirm)).status,
      409,
    );
    assert.equal((await snapshot(other)).devices.length, 0);
    const revoke = "/api/v1/devices/" + device.device_id + "/revoke";
    assert.equal((await request(revoke, other, "POST")).status, 409);
    const active = (await snapshot(admin)).devices[0];
    assert(active.last_sync_at && !active.paused);
    assert.equal(active.last_proxy_at, null);
    assert.equal((await cli("down")).state, "paused");
    const paused = (await snapshot(alice)).devices[0];
    assert.equal(paused.paused, true);
    assert.equal(paused.last_sync_at, active.last_sync_at);
    assert.equal(paused.revoked_at, null);
    assert.equal((await cli("up")).config.device_id, device.device_id);
    assert.equal((await cli("stop")).state, "stopped");
    await delay(180);
    const before = watches;
    const resumed = await cli("up");
    assert.equal(resumed.public_key, up.public_key);
    assert.equal(resumed.policy_watch, true);
    // A heartbeat must neither reconnect nor download a new snapshot.
    const initialSyncs = syncs;
    const seen = (await snapshot(alice)).devices[0].last_sync_at;
    await delay(26500);
    const idle = await cli("status");
    assert.equal(idle.last_sync, resumed.last_sync);
    assert.equal(idle.state, "synced");
    assert.equal(watches, before + 1);
    assert.equal(syncs, initialSyncs);
    assert.equal(heartbeats, 0);
    assert(stream.headersSent);
    assert.equal((await snapshot(alice)).devices[0].last_sync_at, seen);
    const currentSettings = (await snapshot(admin)).settings;
    assert.equal(
      (
        await settings({
          ...currentSettings,
          audit_minutes: currentSettings.audit_minutes === 20 ? 15 : 20,
        })
      ).status,
      204,
    );
    await delay(1100);
    assert.equal(
      syncs,
      initialSyncs,
      "console-only settings must not resync devices",
    );
    const submittedAt = performance.now();
    const report = await request("/api/v1/applications", alice, "POST", {
      targets: "192.0.2.128/25",
      reason: "overlap",
      hours: 2,
      accepted_version: "v1",
    });
    assert.equal(report.status, 204);
    const added = await waitFor((s) => s.config?.scopes.length === 2, 2500);
    const submitMs = performance.now() - submittedAt;
    assert.deepEqual(
      added.config.scopes.map((s) => s.cidr),
      ["192.0.2.0/25", "192.0.2.128/25"],
    );
    const latest = (await snapshot(alice)).applications[0];
    // A moderator action must wake Alice's existing stream, not the admin's.
    const revokedAt = performance.now();
    assert.equal(
      (
        await request(
          "/api/v1/applications/" + latest.id + "/revoke",
          admin,
          "POST",
        )
      ).status,
      204,
    );
    const updated = await waitFor((s) => s.config?.scopes.length === 1, 2500);
    const revokeMs = performance.now() - revokedAt;
    console.log(
      `Policy push: submit ${submitMs.toFixed()} ms, admin revoke ${revokeMs.toFixed()} ms`,
    );
    assert.deepEqual(
      updated.config.scopes.map((s) => s.cidr),
      ["192.0.2.0/25"],
    );
    assert.equal(
      (
        await settings({
          ...(await snapshot(admin)).settings,
          gateway_endpoint: "gateway.example:51821",
        })
      ).status,
      204,
    );
    await waitFor(
      (s) => s.config?.gateway?.endpoint === "gateway.example:51821",
      2500,
    );
    assert.equal(watches, before + 1);
    assert.equal(syncs, initialSyncs + 3);
    console.log("One SSE connection across idle, submit, revoke and settings");
    // Commit a settings change in the reconnect gap. The initial SSE
    // version must trigger a sync even though the notification was missed.
    // Leave the proxy's upstream open while the daemon switches connections.
    // Both listeners may overlap until expiry or explicit revocation.
    halfOpen = stream;
    const previous = upstreamStream;
    previous.unpipe(halfOpen);
    previous.resume();
    halfOpen.destroy();
    assert.equal(
      (
        await settings({
          ...(await snapshot(admin)).settings,
          gateway_endpoint,
        })
      ).status,
      204,
    );
    await waitFor(
      (s) => s.config?.gateway?.endpoint === gateway_endpoint,
      5000,
    );
    assert.equal(watches, before + 2);
    assert.equal(syncs, initialSyncs + 4);
    assert(!previous.readableEnded);
    await page.reload();
    await page.getByText("已授权", { exact: true }).waitFor();
    await page.getByText("最近同步", { exact: true }).waitFor();
    await page.getByText("最近代理活动", { exact: true }).waitFor();
    await page.setViewportSize({ width: 390, height: 844 });
    assert(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth,
      ),
    );
    await button("撤销").click();
    await button("确认撤销").click();
    await page.getByText("已撤销", { exact: true }).waitFor();
    await waitFor((s) => s.state === "revoked", 2500);
    assert(previous.readableEnded, "revocation must end both streams");
    const pending = await cli("up", "--server", base);
    assert.notEqual(pending.public_key, up.public_key);
    assert.equal(
      (
        await request("/api/v1/devices/approve", alice, "POST", {
          code: pending.pairing_code,
          public_key: pending.public_key,
        })
      ).status,
      204,
    );
    assert.equal((await cli("sync")).state, "synced");
    assert.equal(
      (
        await request("/api/v1/users/" + userId + "/status", admin, "PUT", {
          disabled: true,
        })
      ).status,
      204,
    );
    await waitFor((s) => s.state === "revoked", 2500);
    assert.equal(
      (
        await request("/api/v1/users/" + userId + "/status", admin, "PUT", {
          disabled: false,
        })
      ).status,
      204,
    );
    const last = await cli("up", "--server", base);
    assert.equal((await cli("logout")).state, "signed_out");
    assert.equal(
      (
        await request("/api/v1/devices/preview", admin, "POST", {
          code: last.pairing_code,
        })
      ).status,
      409,
    );
    assert.equal(
      (
        await settings({
          ...(await snapshot(admin)).settings,
          enrollment_open: false,
        })
      ).status,
      204,
    );
    await assert.rejects(cli("up", "--server", base), /关闭设备注册/);
    assert.deepEqual(errors, []);
    console.log(
      "Browser SSO + device registration, daemon recovery, sync, isolation, revocation and disable passed",
    );
  } finally {
    await cli("stop").catch(() => {});
    proxy.close();
    await browser.close();
  }
}
