import { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import "./style.css";

type Overview = {
  version: string;
  users: number;
  disabled_users: number;
  devices: number;
  applications: number;
  active_applications: number;
  invalidated_applications: number;
  audit_window_seconds: number;
};

function Report({ data }: { data: Overview }) {
  const stats = [
    ["报备总数", data.applications],
    ["有效期内", data.active_applications],
    ["已撤销", data.invalidated_applications],
    ["已过期", data.applications - data.active_applications - data.invalidated_applications],
  ] as const;

  return <>
    <dl className="stats">
      {stats.map(([label, count]) =>
        <div key={label}><dt>{label}</dt><dd>{count.toLocaleString()}</dd></div>)}
    </dl>
    <div className="columns">
      <section>
        <h2>用户与设备</h2>
        <dl>
          <div><dt>用户总数</dt><dd>{data.users}</dd></div>
          <div><dt>已禁用账号</dt><dd>{data.disabled_users}</dd></div>
          <div><dt>未撤销设备</dt><dd>{data.devices}</dd></div>
        </dl>
      </section>
      <section>
        <h2>服务状态</h2>
        <dl>
          <div><dt>数据库</dt><dd className="ready">SQLite · 已连接</dd></div>
          <div><dt>网关</dt><dd>未接入</dd></div>
          <div><dt>默认审计窗口</dt><dd>{data.audit_window_seconds / 60} 分钟</dd></div>
        </dl>
      </section>
    </div>
    <footer>Outpost v{data.version} · 本机只读视图</footer>
  </>;
}

function App() {
  const [data, setData] = useState<Overview>();
  const [loading, setLoading] = useState(true);
  const [at, setAt] = useState("");
  async function refresh() {
    setLoading(true);
    try {
      const response = await fetch("/api/v1/overview", { cache: "no-store", signal: AbortSignal.timeout(5000) });
      if (!response.ok) throw new Error();
      setData(await response.json());
      setAt(new Date().toLocaleTimeString("zh-CN", { hour12: false }));
    } catch {
      setData(undefined);
      setAt("");
    } finally {
      setLoading(false);
    }
  }
  useEffect(() => { void refresh(); }, []);
  return <>
    <header><div className="wrap">
      <svg width="31" height="34" viewBox="0 0 32 36" fill="none" aria-hidden="true">
        <path d="M16 2 30 10v16l-14 8-14-8V10z" stroke="#59dabe" strokeWidth="2.5"/>
        <path d="M9 13h14l-3 5 2 7-6-3-6 3 2-7z" fill="#59dabe"/>
      </svg>
      <strong>Outpost</strong><span>管理控制台</span>
    </div></header>
    <main className="wrap">
      <div className="heading">
        <h1>运行总览</h1>
        <div className="refresh">
          {at && <time>更新于 {at}</time>}
          <button disabled={loading} onClick={refresh}>{loading ? "读取中" : "刷新"}</button>
        </div>
      </div>
      {data ? <Report data={data} /> : loading ? <p>正在读取本机记录…</p> :
        <p role="alert">无法读取总览。请确认服务已启动，再点击刷新。</p>}
    </main>
  </>;
}

createRoot(document.getElementById("root")!).render(<App />);
