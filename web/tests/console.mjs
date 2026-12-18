import { chromium } from "playwright-core";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { once } from "node:events";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../../", import.meta.url));
const dir = await mkdtemp(join(tmpdir(), "outpost-test-"));
const env = { ...process.env, OUTPOST_PORT: "0", OUTPOST_DATA_DIR: dir };
// This suite always targets the isolated local console.
for (const key of Object.keys(env))
  if (key.startsWith("OUTPOST_OIDC_")) delete env[key];
let server, browser;
async function start() {
  server = spawn(join(root, "target/debug/outpost-server"), [], {
    cwd: root,
    env,
  });
  const lines = createInterface({ input: server.stderr });
  const [line] = await once(lines, "line");
  const url = String(line).match(/http:\/\/127\.0\.0\.1:\d+/)?.[0];
  assert(url, String(line));
  lines.on("line", console.error);
  return url;
}
async function stop() {
  if (server?.exitCode === null) {
    const exit = once(server, "exit");
    server.kill("SIGINT");
    await exit;
  }
}
try {
  let url = await start();
  browser = await chromium.launch({ executablePath: process.env.CHROME });
  const page = await browser.newPage({
    viewport: { width: 1340, height: 860 },
  });
  page.setDefaultTimeout(4500);
  const errors = [];
  page.on("pageerror", (e) => {
    console.error(e);
    errors.push(e);
  });
  const see = (s) => page.getByText(s, { exact: true }).first().waitFor();
  const click = (s) => page.getByText(s, { exact: true }).first().click();
  const capture = async (name) => {
    if (process.env.PREVIEW) {
      await page.waitForTimeout(320);
      await page.screenshot({
        path: join(root, "target", name + ".png"),
        fullPage: true,
      });
    }
  };
  const button = (s) => page.getByRole("button", { name: s, exact: true });
  const api = async (path = "console", options = {}) =>
    fetch(url + "/api/v1/" + path, {
      ...options,
      headers: {
        "X-Outpost-Console": "1",
        "Content-Type": "application/json",
        ...options.headers,
      },
    });
  const read = async () => await (await api()).json();
  await page.goto(url);
  await see("暂无路由规则");
  await capture("home");
  await page
    .getByRole("link", { name: "流量审计", exact: true })
    .first()
    .click();
  await see("暂无流量记录");
  await capture("audit");
  await page.getByLabel("审计结果").selectOption("deny");
  await see("没有匹配的流量记录");
  await page.route("**/api/v1/audit?action=allow", async (route) => {
    const response = await route.fetch();
    const report = await response.json();
    report.flows = [
      {
        id: 1,
        user_id: 1,
        window_start: 1200,
        window_seconds: 1200,
        dest_ip: "0.0.0.0",
        action: "allow",
        bytes: 100,
        packets: 1,
      },
    ];
    await route.fulfill({ response, json: report });
  });
  await page.getByLabel("审计结果").selectOption("allow");
  await see("其他目标（汇总）");
  await page.getByRole("link", { name: "设置", exact: true }).first().click();
  await page.getByLabel("单次最长时长").fill("12");
  await page.getByLabel("默认有效时长").fill("6");
  await button("保存设置").click();
  await see("已保存");
  await capture("settings");
  const cfg = (await read()).settings;
  assert.equal(cfg.max_hours, 12);
  assert.equal(cfg.audit_minutes, 20);
  assert.equal(
    (
      await api("settings", {
        method: "PUT",
        body: JSON.stringify({ ...cfg, revision: 1 }),
      })
    ).status,
    409,
  );
  assert.equal(
    (
      await api("settings", {
        method: "PUT",
        body: JSON.stringify({ ...cfg, max_hours: 25 }),
      })
    ).status,
    400,
  );
  assert.equal(
    (await api("console", { headers: { Origin: "https://example.com" } }))
      .status,
    403,
  );
  assert.equal((await fetch(url + "/api/v1/console")).status, 403);
  const valid = {
    targets: "192.0.2.0/24",
    reason: "test",
    hours: 2,
    accepted_version: "v1",
  };
  for (const change of [
    { targets: "10.0.0.0/24" },
    { targets: "::1/128" },
    { targets: "fe80::/64" },
    { targets: "::ffff:10.0.0.1" },
    { targets: "::ffff:192.0.2.1" },
    { targets: "2001:db8::/64" },
    { targets: "2001:db8::1" },
    { targets: "192.0.2.1, 2001:db8::1/128" },
    { targets: "2001:db8::/63" },
    { targets: "*.example.com" },
    { targets: "192.0.2.0/23" },
    { hours: 13 },
    { reason: "  " },
    { accepted_version: "" },
  ]) {
    assert.equal(
      (
        await api("applications", {
          method: "POST",
          body: JSON.stringify({ ...valid, ...change }),
        })
      ).status,
      400,
    );
  }
  await click("路由规则");
  await button("新增路由规则").click();
  assert.equal(await page.locator("[name=hours]").inputValue(), "6");
  await page.locator("[name=targets]").fill("2001:db8::/64");
  await page.locator("[name=reason]").fill("本地控制台验收");
  assert(await button("保存规则").isDisabled());
  await page.getByRole("checkbox").check();
  await button("保存规则").click();
  await page.getByRole("alert").filter({ hasText: "不支持 IPv6" }).waitFor();
  assert.equal((await read()).applications.length, 0);
  await page.locator("[name=targets]").fill("192.0.2.0/24, 198.51.100.8/32");
  await page.getByRole("alert").waitFor({ state: "detached" });
  await capture("dialog");
  await button("保存规则").click();
  await see("路由规则已保存。");
  await see("本地控制台验收");
  await stop();
  url = await start();
  const state = await read();
  assert.deepEqual(state.applications[0].targets, [
    "192.0.2.0/24",
    "198.51.100.8/32",
  ]);
  assert.equal(state.applications.length, 1);
  assert.equal(state.settings.default_hours, 6);
  assert.equal(state.events.length, 2);
  await page.goto(url);
  await see("本地控制台验收");
  await capture("withdata");
  await page.getByRole("button", { name: /192\.0\.2\.0/ }).click();
  await button("撤销规则").click();
  await page.getByText(/等 2 个目标/).waitFor();
  await button("确认撤销").click();
  await see("已撤销");
  assert.equal(
    (await api("applications/1/revoke", { method: "POST" })).status,
    409,
  );
  assert.equal((await read()).events.length, 3);
  // Newly saved rules should be visible even when created from an empty filtered view.
  await page.goto(url + "/#/?status=expired");
  const search = page.getByRole("searchbox");
  await search.fill("找不到的目标");
  await page.getByText("没有符合条件的路由规则").waitFor();
  await button("新增路由规则").click();
  await page.locator("[name=targets]").fill("203.0.113.12");
  await page.locator("[name=reason]").fill("筛选后新增");
  await page.getByRole("checkbox").check();
  await button("保存规则").click();
  await see("筛选后新增");
  assert.equal(await search.inputValue(), "");
  assert(!page.url().includes("status=expired"));
  assert.equal((await fetch(url + "/agent.md")).status, 404);
  await page.goto(url + "/#/guide");
  await page.getByRole("heading", { name: "使用说明" }).waitFor();
  assert.equal(await button("复制 AI 提示词").count(), 0);
  await page.getByRole("link", { name: "新增路由规则" }).click();
  await page.getByRole("dialog").waitFor();
  assert(!(await page.getByRole("checkbox").isChecked()));
  await button("取消").click();
  await page.emulateMedia({ colorScheme: "dark" });
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto(url + "/#/");
  await button("新增路由规则").waitFor();
  await capture("mobile");
  await button("新增路由规则").click();
  await page.getByRole("dialog").waitFor();
  assert(
    await page
      .getByRole("dialog")
      .evaluate((el) => el.scrollWidth <= el.clientWidth),
  );
  await capture("mobile-rule");
  await button("取消").click();
  for (const path of ["", "log", "settings", "guide"]) {
    await page.goto(url + "/#/" + path);
    await page.waitForTimeout(260);
    const ok = await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    );
    assert(ok, "mobile overflow on " + path);
  }
  await page.goto(url + "/#/people");
  await page.getByRole("heading", { name: "路由规则" }).waitFor();
  assert.deepEqual(errors, []);
  console.log("Dashboard E2E passed");
} finally {
  await browser?.close();
  await stop();
  await rm(dir, { recursive: true, force: true });
}
