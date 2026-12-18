// Run after the production web build. Mock the application API, never contact an IdP.
import { chromium } from "playwright-core";
import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";

const origin = "http://127.0.0.1:8700";
const browser = await chromium.launch({ executablePath: process.env.CHROME });
try {
  const context = await browser.newContext({
    viewport: { width: 390, height: 844 },
  });
  const errors = [];
  context.on("weberror", (error) => errors.push(error.error()));
  context.setDefaultTimeout(4500);
  const users = [
    { id: 1, subject: "alice", local: false, disabled_at: null },
    { id: 2, subject: "b".repeat(64), local: false, disabled_at: null },
    { id: 3, subject: "local", local: true, disabled_at: null },
  ];
  const report = {
    id: 1,
    user_id: 1,
    targets: ["192.0.2.0/24"],
    reason: "个人记录",
    submitted_at: 1,
    expires_at: 5000,
    invalidated_at: null,
    agreement_version: "v1",
  };
  let viewer;
  let logout = false;
  await context.route("**/*", (route) => {
    const req = route.request();
    const { pathname, origin: target } = new URL(req.url());
    assert.equal(target, origin);
    if (pathname === "/" || pathname.startsWith("/assets/")) {
      const file = pathname === "/" ? "index.html" : pathname.slice(1);
      return route.fulfill({
        path: fileURLToPath(new URL("../dist/" + file, import.meta.url)),
      });
    }
    if (pathname === "/auth/login") {
      assert.equal(req.url(), origin + "/auth/login");
      viewer = { ...users[0], admin: false };
      return route.fulfill({ status: 302, headers: { location: "/" } });
    }
    assert.equal(req.headers()["x-outpost-console"], "1");
    if (pathname === "/auth/logout") {
      assert.equal(req.method(), "POST");
      logout = true;
      viewer = undefined;
      return route.fulfill({ status: 204 });
    }
    if (!viewer) return route.fulfill({ status: 401, body: "loginRequired" });
    if (viewer.disabled_at)
      return route.fulfill({ status: 403, body: "forbidden" });
    if (pathname === "/api/v1/applications/1/revoke") {
      assert.equal(req.method(), "POST");
      assert.equal(viewer.admin, true);
      assert.equal(report.invalidated_at, null);
      report.invalidated_at = 300;
      return route.fulfill({ status: 204 });
    }
    if (pathname === "/api/v1/users/1/status") {
      assert.equal(req.method(), "PUT");
      assert.deepEqual(req.postDataJSON(), { disabled: true });
      users[0].disabled_at = 301;
      return route.fulfill({ status: 204 });
    }
    if (pathname === "/api/v1/agent-tokens") {
      assert.equal(req.method(), "POST");
      return route.fulfill({ json: { token: "op_test", expires_at: 29100 } });
    }
    assert.equal(pathname, "/api/v1/console");
    return route.fulfill({
      json: {
        now: 300,
        version: "test",
        agreement: "v1",
        viewer,
        settings: {
          max_hours: 24,
          default_hours: 12,
          enrollment_open: true,
          gateway_endpoint: "",
          gateway_public_key: "",
          audit_minutes: 20,
          revision: 1,
        },
        users: viewer.admin ? users : [viewer],
        applications: [report],
        devices: [],
        events: [],
      },
    });
  });
  const page = await context.newPage();
  // Copying must never fall back to a dialog the user has to copy from.
  const dialogs = [];
  page.on("dialog", (dialog) => {
    dialogs.push(dialog.message());
    void dialog.dismiss();
  });
  const button = (name) => page.getByRole("button", { name, exact: true });
  const link = (name) => page.getByRole("link", { name, exact: true });
  const login = link("使用统一身份认证登录");
  // On a phone the sidebar is a drawer behind the header's trigger.
  const openNavigation = async () => {
    await button("Toggle Sidebar").click();
    await page.locator("nav a").first().waitFor();
  };
  const fits = async () =>
    assert(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth,
      ),
    );
  for (const [code, text] of [
    ["failed", "登录未完成"],
    ["expired", "登录已过期"],
    ["disabled", "账号已禁用"],
  ]) {
    await page.goto(origin + "/?auth=" + code);
    await login.waitFor();
    assert.equal(await login.getAttribute("href"), "/auth/login");
    assert.match(await page.getByRole("alert").textContent(), new RegExp(text));
    await fits();
  }
  // A draft survives the login redirect. Neither a link nor an earlier
  // checkbox selection grants consent for a different draft.
  const draft =
    origin +
    "/#/?draft=1&targets=192.0.2.2&hours=3&reason=test%20%23A&accepted_version=v1&accepted=true";
  await page.goto(draft);
  await login.click();
  await page.getByText(/这是一份预填草稿/).waitFor();
  assert.equal(await page.locator("[name=targets]").inputValue(), "192.0.2.2");
  assert.equal(await page.locator("[name=reason]").inputValue(), "test #A");
  assert.equal(await page.locator("[name=hours]").inputValue(), "3");
  const consent = page.getByRole("checkbox");
  assert(!(await consent.isChecked()));
  assert(await button("保存规则").isDisabled());
  await consent.check();
  assert(await button("保存规则").isEnabled());
  await page.goto(draft.replace("192.0.2.2", "192.0.2.3"));
  await page.locator('[name=targets][value="192.0.2.3"]').waitFor();
  assert(!(await consent.isChecked()));
  assert(await button("保存规则").isDisabled());
  await button("取消").click();
  await page.waitForURL(origin + "/#/");
  for (const route of ["settings", "users", "log", "reports", "audit"]) {
    await page.goto(origin + "/#/" + route);
    await page.waitForURL(origin + "/#/");
    await page.getByRole("heading", { name: "路由规则" }).waitFor();
    await openNavigation();
    assert.deepEqual(await page.locator("nav a").allTextContents(), [
      "路由规则",
      "设备",
      "使用说明",
    ]);
    await page.keyboard.press("Escape");
    await page.locator("nav a").first().waitFor({ state: "detached" });
  }
  // In login mode the copied prompt carries a freshly issued token.
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.goto(origin + "/#/devices");
  await link("安装客户端").waitFor();
  assert.equal(await button("复制安装命令").count(), 0);
  await link("安装客户端").click();
  await page.waitForURL(origin + "/#/guide");
  await button("Linux / macOS").click();
  await button("复制安装命令").click();
  assert.equal(
    await page.evaluate(() => navigator.clipboard.readText()),
    `curl -fsSL '${origin}/install.sh' | sh -s -- '${origin}'`,
  );
  await fits();
  await button("Windows").click();
  await button("复制安装命令").click();
  const ps = await page.evaluate(() => navigator.clipboard.readText());
  assert(
    ps.includes(origin + "/install.ps1") &&
      ps.endsWith("-Server '" + origin + "'"),
  );
  await fits();
  await page.getByRole("heading", { name: "快速开始" }).waitFor();
  await page.getByRole("heading", { name: "确认连通" }).waitFor();
  assert.equal(
    await page.getByRole("heading", { name: "启动出口服务" }).count(),
    0,
  );
  assert.equal(await page.getByText("未配置出口").count(), 0);
  await button("复制 AI 提示词").click();
  await page.getByText("已复制（8 小时内有效）").waitFor();
  const prompt = await page.evaluate(() => navigator.clipboard.readText());
  assert(prompt.includes("'op_test'"), prompt);
  assert(prompt.includes("Authorization: Bearer"), prompt);
  assert(prompt.includes("禁止代我同意或提交报备"), prompt);
  assert(prompt.includes(origin + "/agent.md"), prompt);
  assert(!prompt.includes("部署与升级"), prompt);
  await page.goto(origin + "/#/");
  await button("查看当前账号").click();
  await page.getByText("普通用户").waitFor();
  await button("关闭").click();
  await button("新增路由规则").waitFor();
  await button("192.0.2.0/24").click();
  await button("撤销规则").click();
  viewer = undefined;
  await button("确认撤销").click();
  await login.waitFor();
  assert.equal(await page.locator("[role=dialog], table, .account").count(), 0);
  viewer = { ...users[1], admin: true };
  await page.reload();
  await page.getByText("暂无路由规则").waitFor();
  await page.getByText("未配置出口").waitFor();
  await page.goto(origin + "/#/guide");
  assert.equal(
    await page.getByRole("heading", { name: "启动出口服务" }).count(),
    0,
  );
  await page.getByRole("heading", { name: "安装客户端" }).waitFor();
  await fits();
  // An administrator's prompt adds deployment and the settings.
  await page
    .getByText("部署和升级服务端，在服务器上运行命令前先问你")
    .waitFor();
  await button("复制 AI 提示词").click();
  await page.getByText("已复制（8 小时内有效）").waitFor();
  const adminPrompt = await page.evaluate(() => navigator.clipboard.readText());
  assert(adminPrompt.includes("「部署与升级」"), adminPrompt);
  assert(adminPrompt.includes("修改控制台设置"), adminPrompt);
  await page.goto(origin + "/#/");
  await page.getByText("暂无路由规则").waitFor();
  assert.equal(await button("192.0.2.0/24").count(), 0);
  await openNavigation();
  await link("全部规则").click();
  await page.locator("nav a").first().waitFor({ state: "detached" });
  assert.equal(await button("新增路由规则").count(), 0);
  await button("192.0.2.0/24").click();
  await button("撤销规则").click();
  const dialog = page.getByRole("dialog");
  await dialog.getByText(/alice.*192\.0\.2\.0/).waitFor();
  await button("取消").click();
  await button("关闭").click();
  assert.equal(report.invalidated_at, null);
  await button("撤销").click();
  await dialog.getByText(/alice.*192\.0\.2\.0/).waitFor();
  await fits();
  await button("确认撤销").click();
  await page.locator("tbody").getByText("已撤销").waitFor();
  assert.equal(await button("撤销").count(), 0);
  await button("192.0.2.0/24").click();
  await dialog.getByText("撤销时间").waitFor();
  assert.equal(await button("撤销规则").count(), 0);
  await button("关闭").click();
  await fits();
  await openNavigation();
  await link("用户").click();
  await page.locator("nav a").first().waitFor({ state: "detached" });
  await page.getByText("当前账号").waitFor();
  assert.equal(await button("禁用").count(), 1);
  assert.equal(await page.getByText("本机管理员").count(), 0);
  assert.equal(await page.locator("tbody tr").count(), 2);
  await fits();
  await button("禁用").click();
  await button("确认禁用").click();
  await button("启用").waitFor();
  const other = await context.newPage();
  await other.goto(origin);
  await other.getByRole("button", { name: "退出登录" }).waitFor();
  await button("退出登录").click();
  await login.waitFor();
  await other.getByRole("link", { name: "使用统一身份认证登录" }).waitFor();
  assert(logout);
  viewer = { ...users[0], admin: false };
  await page.goto(origin);
  await login.waitFor();
  assert.match(await page.getByRole("alert").textContent(), /无法访问控制台/);
  assert.deepEqual(errors, []);
  assert.deepEqual(dialogs, []);
  console.log("OIDC UI tests passed (mock API)");
} finally {
  await browser.close();
}
