import { StrictMode, useEffect } from "react";
import { createRoot } from "react-dom/client";
import {
  HashRouter,
  Navigate,
  NavLink,
  Route,
  Routes,
  useLocation,
} from "react-router";
import {
  QueryClient,
  QueryClientProvider,
  useQuery,
} from "@tanstack/react-query";
import { load } from "./api";
import { Reports } from "./reports";
import { Log } from "./log";
import { Preferences } from "./settings";
import "./style.css";

const pages = [
  { path: "/", title: "报备单" },
  { path: "/log", title: "操作记录" },
  { path: "/settings", title: "设置" },
];

function Mark() {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true" className="mark">
      <path d="M6 2.5v19" stroke="currentColor" strokeWidth="2.2" />
      <path d="M7 3.5h12l-3.2 4.25L19 12H7z" fill="currentColor" />
    </svg>
  );
}

function Console() {
  const { pathname } = useLocation();
  const query = useQuery({
    queryKey: ["console"],
    queryFn: load,
    retry: 1,
    refetchInterval: 15000,
  });
  const data = query.data;
  const page = pages.find((p) => p.path === pathname);
  useEffect(() => {
    document.title = (page ? page.title + " · " : "") + "Outpost";
  }, [page]);
  const offline = query.isError;
  return (
    <>
      <header className="topbar">
        <div className="frame">
          <NavLink to="/" className="brand" aria-label="Outpost">
            <Mark />
            <span>Outpost</span>
          </NavLink>
          <nav aria-label="主导航">
            {pages.map((p) => (
              <NavLink key={p.path} to={p.path} end>
                {p.title}
              </NavLink>
            ))}
          </nav>
          <span
            className="station"
            data-offline={offline || undefined}
            title={data ? "Outpost v" + data.version : undefined}
          >
            <i aria-hidden />
            <span>{offline ? "本机服务无响应" : "仅本机 · 网关未连接"}</span>
          </span>
        </div>
      </header>
      <main className="frame">
        {data ? (
          <Routes>
            <Route path="/" element={<Reports data={data} />} />
            <Route path="/log" element={<Log data={data} />} />
            <Route path="/settings" element={<Preferences data={data} />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        ) : (
          <p className="placeholder" role={offline ? "alert" : "status"}>
            {offline ? "无法连接本机服务，稍后会自动重试。" : "正在载入…"}
          </p>
        )}
      </main>
    </>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <QueryClientProvider client={new QueryClient()}>
      <HashRouter>
        <Console />
      </HashRouter>
    </QueryClientProvider>
  </StrictMode>,
);
