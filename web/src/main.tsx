import { type ReactNode, StrictMode, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  HashRouter,
  Link,
  Navigate,
  Route,
  Routes,
  useLocation,
} from "react-router";
import {
  QueryClient,
  QueryClientProvider,
  useMutation,
  useQuery,
} from "@tanstack/react-query";
import {
  ClipboardList,
  Monitor,
  History,
  Settings,
  Users as People,
} from "lucide-react";
import {
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  DashboardHeader,
  DashboardShell,
  DialogFooter,
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  TooltipProvider,
  useSidebar,
} from "@lexmount.com/abyss-ui";
import {
  load,
  logout,
  type SignedOut,
  useEndSession,
  type Snapshot,
} from "./api";
import { NewReport, Reports } from "./reports";
import { Log } from "./log";
import { Preferences } from "./settings";
import { Devices } from "./devices";
import { Users } from "./users";
import { Facts, Modal } from "./shared";
import "./style.css";

// abyss-ui switches palettes with a `.dark` class; follow the system setting.
const darkScheme = matchMedia("(prefers-color-scheme: dark)");
const applyScheme = () =>
  document.documentElement.classList.toggle("dark", darkScheme.matches);
applyScheme();
darkScheme.addEventListener("change", applyScheme);

function Mark({ className = "size-5" }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 24 24"
      aria-hidden="true"
      className={"text-primary " + className}
    >
      <path d="M6 2.5v19" stroke="currentColor" strokeWidth="2.2" />
      <path d="M7 3.5h12l-3.2 4.25L19 12H7z" fill="currentColor" />
    </svg>
  );
}

function Login({ signedOut }: SignedOut) {
  const reason =
    signedOut === "login"
      ? new URLSearchParams(window.location.search).get("auth")
      : signedOut;
  const errors = new Map([
    ["disabled", "账号已禁用，请联系管理员。"],
    ["forbidden", "无法访问控制台，请检查访问地址或联系管理员。"],
    ["expired", "登录已过期，请重新登录。"],
    ["failed", "登录未完成，请重试。"],
  ]);
  const error = errors.get(reason ?? "");
  return (
    <main className="bg-background grid min-h-svh place-items-center p-4">
      <Card className="w-full max-w-sm">
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-xl">
            <Mark className="size-6" />
            Outpost
          </CardTitle>
        </CardHeader>
        <CardContent className="grid gap-4">
          {error && (
            <p className="notice" role="alert">
              {error}
            </p>
          )}
          <Button asChild>
            <a
              href={
                window.location.hash === "#/devices"
                  ? "/auth/login?devices=true"
                  : "/auth/login"
              }
            >
              使用统一身份认证登录
            </a>
          </Button>
        </CardContent>
      </Card>
    </main>
  );
}

type Page = {
  path: string;
  title: string;
  icon: typeof ClipboardList;
  element: ReactNode;
};

function Navigation({
  pages,
  data,
  offline,
}: {
  pages: Page[];
  data: Snapshot;
  offline: boolean;
}) {
  const { viewer } = data;
  const { pathname } = useLocation();
  const { setOpenMobile } = useSidebar();
  const close = () => setOpenMobile(false);
  return (
    <Sidebar variant="sidebar">
      <SidebarHeader>
        <Link
          to="/"
          onClick={close}
          className="flex items-center gap-2 px-2 py-1.5 text-base font-semibold tracking-tight"
        >
          <Mark />
          Outpost
        </Link>
      </SidebarHeader>
      <SidebarContent>
        <SidebarGroup>
          <nav aria-label="主导航">
            <SidebarMenu>
              {pages.map(({ path, title, icon: Icon }) => (
                <SidebarMenuItem key={path}>
                  <SidebarMenuButton asChild isActive={pathname === path}>
                    <Link
                      to={path}
                      onClick={close}
                      aria-current={pathname === path ? "page" : undefined}
                    >
                      <Icon />
                      {title}
                    </Link>
                  </SidebarMenuButton>
                </SidebarMenuItem>
              ))}
            </SidebarMenu>
          </nav>
        </SidebarGroup>
      </SidebarContent>
      <SidebarFooter className="p-3">
        <div
          className="text-muted-foreground flex items-center gap-2 px-2 py-1 text-xs"
          title={"Outpost v" + data.version}
        >
          <span
            className={
              "size-1.5 rounded-full " +
              (offline ? "bg-destructive" : "bg-primary")
            }
          />
          {offline
            ? viewer.local
              ? "本机服务无响应"
              : "服务无响应"
            : viewer.local
              ? "仅本机 · 网关未连接"
              : "网关未连接"}
        </div>
      </SidebarFooter>
    </Sidebar>
  );
}

function Console({ data, offline }: { data: Snapshot; offline: boolean }) {
  const { pathname } = useLocation();
  const { viewer } = data;
  const [showIdentity, setShowIdentity] = useState(false);
  const [creating, setCreating] = useState(false);
  const pages: Page[] = [
    {
      path: "/",
      title: "报备单",
      icon: ClipboardList,
      element: <Reports data={data} />,
    },
    ...(!viewer.local
      ? [
          {
            path: "/devices",
            title: "设备",
            icon: Monitor,
            element: <Devices data={data} />,
          },
        ]
      : []),
    ...(viewer.admin && !viewer.local
      ? [
          {
            path: "/users",
            title: "用户",
            icon: People,
            element: <Users data={data} />,
          },
        ]
      : []),
    ...(viewer.admin
      ? [
          {
            path: "/log",
            title: "操作记录",
            icon: History,
            element: <Log data={data} />,
          },
          {
            path: "/settings",
            title: "设置",
            icon: Settings,
            element: <Preferences data={data} />,
          },
        ]
      : []),
  ];
  const title = pages.find((p) => p.path === pathname)?.title;
  useEffect(() => {
    document.title = (title ? title + " · " : "") + "Outpost";
    return () => {
      document.title = "Outpost";
    };
  }, [title]);
  const endSession = useEndSession();
  const signOut = useMutation({
    mutationFn: logout,
    onSuccess: async () => {
      sessionChanges?.postMessage("logout");
      await endSession("login");
    },
    onError: async (error) => {
      if (error.message === "loginRequired") await endSession("expired");
    },
  });
  return (
    <DashboardShell
      sidebar={<Navigation pages={pages} data={data} offline={offline} />}
      header={
        <DashboardHeader>
          {!viewer.local && (
            <div className="account flex min-w-0 items-center gap-1">
              <Button
                variant="ghost"
                size="sm"
                aria-label="查看当前账号"
                title={viewer.subject}
                className="max-w-36 sm:max-w-64"
                onClick={() => setShowIdentity(true)}
              >
                <bdi className="block min-w-0 truncate">{viewer.subject}</bdi>
              </Button>
              <Button
                variant="outline"
                size="sm"
                disabled={signOut.isPending}
                onClick={() => signOut.mutate()}
              >
                {signOut.isPending ? "退出中…" : "退出登录"}
              </Button>
            </div>
          )}
        </DashboardHeader>
      }
      title={title}
      headerAction={
        pathname === "/" ? (
          <Button onClick={() => setCreating(true)}>新建报备</Button>
        ) : null
      }
    >
      <div className="page">
        {signOut.isError && (
          <p className="notice" role="alert">
            退出失败，请重试。
          </p>
        )}
        {offline && !viewer.local && (
          <p className="notice" role="alert">
            无法连接服务，正在重试。
          </p>
        )}
        <Routes>
          {pages.map(({ path, element }) => (
            <Route key={path} path={path} element={element} />
          ))}
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </div>
      {creating && <NewReport data={data} close={() => setCreating(false)} />}
      {showIdentity && (
        <Modal title="当前账号" close={() => setShowIdentity(false)}>
          <Facts
            rows={[
              ["角色", viewer.admin ? "管理员" : "普通用户"],
              ["账号标识", <bdi className="font-mono">{viewer.subject}</bdi>],
            ]}
          />
          <DialogFooter>
            <Button variant="outline" onClick={() => setShowIdentity(false)}>
              关闭
            </Button>
          </DialogFooter>
        </Modal>
      )}
    </DashboardShell>
  );
}

const sessionChanges =
  typeof BroadcastChannel === "undefined"
    ? null
    : new BroadcastChannel("outpost-session");

function App() {
  const endSession = useEndSession();
  useEffect(() => {
    const receive = (event: MessageEvent) => {
      if (event.data === "logout") void endSession("login");
    };
    sessionChanges?.addEventListener("message", receive);
    return () => sessionChanges?.removeEventListener("message", receive);
  }, [endSession]);
  const query = useQuery({
    queryKey: ["console"],
    queryFn: load,
    retry: 1,
    refetchInterval: (q) =>
      q.state.data && "signedOut" in q.state.data
        ? false
        : window.location.hash === "#/devices"
          ? 5000
          : 15000,
  });
  const data = query.data;
  if (!data)
    return (
      <p
        className="text-muted-foreground grid min-h-svh place-items-center p-4"
        role={query.isError ? "alert" : "status"}
      >
        {query.isError ? "无法连接服务，稍后会自动重试。" : "正在载入…"}
      </p>
    );
  if ("signedOut" in data) return <Login {...data} />;
  // Reset drafts and open dialogs when a different account signs in.
  return (
    <Console
      key={data.viewer.local ? "local" : data.viewer.id}
      data={data}
      offline={query.isError}
    />
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <QueryClientProvider client={new QueryClient()}>
      <HashRouter>
        <TooltipProvider>
          <App />
        </TooltipProvider>
      </HashRouter>
    </QueryClientProvider>
  </StrictMode>,
);
