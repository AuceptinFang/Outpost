import {
  type MouseEvent,
  type ReactNode,
  StrictMode,
  useEffect,
  useRef,
  useState,
} from "react";
import { flushSync } from "react-dom";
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
  useInfiniteQuery,
} from "@tanstack/react-query";
import {
  Activity,
  BookOpen,
  ClipboardList,
  Monitor,
  History,
  Plus,
  Route as RouteIcon,
  Settings,
  Users as People,
} from "lucide-react";
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  DashboardHeader,
  DashboardShell,
  DialogFooter,
  ModeToggleButton,
  Sidebar,
  SidebarContent,
  SidebarGroup,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
  useSidebar,
} from "@lexmount.com/abyss-ui";
import {
  load,
  logout,
  type SignedOut,
  useEndSession,
  type Snapshot,
  useWrite,
} from "./api";
import { Reports } from "./reports";
import { Audit } from "./audit";
import { Log } from "./log";
import { Preferences } from "./settings";
import { Devices } from "./devices";
import { Users } from "./users";
import { Guide } from "./guide";
import { CopyPrompt } from "./agent";
import { Facts, Failure, Modal } from "./shared";
import "./style.css";

// abyss-ui switches palettes with a `.dark` class. Follow the system until
// the user picks a mode, then keep their choice.
const darkScheme = matchMedia("(prefers-color-scheme: dark)");
const prefersDark = () =>
  localStorage.theme ? localStorage.theme === "dark" : darkScheme.matches;
const applyScheme = (dark: boolean) =>
  document.documentElement.classList.toggle("dark", dark);
applyScheme(prefersDark());

function useDarkMode() {
  const [dark, setDark] = useState(prefersDark);
  useEffect(() => {
    applyScheme(dark);
  }, [dark]);
  useEffect(() => {
    const follow = () => {
      if (!localStorage.theme) setDark(darkScheme.matches);
    };
    darkScheme.addEventListener("change", follow);
    return () => darkScheme.removeEventListener("change", follow);
  }, []);
  // Circular reveal from the pointer, taken from the Abyss dashboard; the
  // keyframes ship in abyss-ui's stylesheet and honour reduced motion.
  const busy = useRef(false);
  const toggle = (event: MouseEvent<HTMLButtonElement>) => {
    if (busy.current) return;
    const next = !dark;
    // A keyboard press has no pointer position: grow from the button.
    const box = event.currentTarget.getBoundingClientRect();
    const x = event.detail ? event.clientX : box.left + box.width / 2;
    const y = event.detail ? event.clientY : box.top + box.height / 2;
    const root = document.documentElement;
    root.style.setProperty("--x", (x / innerWidth) * 100 + "%");
    root.style.setProperty("--y", (y / innerHeight) * 100 + "%");
    // The new snapshot must already show the new palette and icon.
    const apply = () => {
      localStorage.theme = next ? "dark" : "light";
      applyScheme(next);
      flushSync(() => setDark(next));
    };
    if (!("startViewTransition" in document)) return apply();
    busy.current = true;
    document.startViewTransition(apply).finished.finally(() => {
      busy.current = false;
    });
  };
  return [dark, toggle] as const;
}

/** Shown only when something needs attention: the service is unreachable, or
 *  an administrator still has to register the gateway. */
function Gateway({ offline }: { offline: boolean }) {
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <Badge
          variant="outline"
          tabIndex={0}
          role="status"
          className="text-muted-foreground gap-1.5 font-normal"
        >
          <span
            aria-hidden
            className={
              "size-1.5 rounded-full " +
              (offline ? "bg-destructive" : "bg-muted-foreground/50")
            }
          />
          {offline ? "服务无响应" : "未配置出口"}
        </Badge>
      </TooltipTrigger>
      <TooltipContent>
        {offline
          ? "正在重试。"
          : "在「设置」里填写出口地址和公钥后，设备才能连上出口。"}
      </TooltipContent>
    </Tooltip>
  );
}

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

function pairCodeFromHash(): string | null {
  const hash = window.location.hash;
  if (!hash.startsWith("#/devices")) return null;
  const query = hash.includes("?") ? hash.slice(hash.indexOf("?") + 1) : "";
  const raw = new URLSearchParams(query).get("code");
  if (!raw) return null;
  const normalized = raw.replace(/[ -]/g, "").toUpperCase();
  return /^[0-9A-F]{12}$/.test(normalized) ? normalized : null;
}

// Keep the draft in this tab through the OIDC round trip. Never send its
// contents to the identity provider or use the draft as a redirect URL.
const pendingDraft = "outpost.pendingDraft";
function rememberDraft() {
  const hash = window.location.hash;
  sessionStorage.removeItem(pendingDraft);
  if (!hash.startsWith("#/?")) return;
  const params = new URLSearchParams(hash.slice(3));
  if (params.get("draft") !== "1") return;
  const fields = new URLSearchParams({ draft: "1" });
  for (const key of ["targets", "reason", "hours"]) {
    const value = params.get(key);
    if (value !== null) fields.set(key, value);
  }
  sessionStorage.setItem(pendingDraft, fields.toString());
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
  const pairCode = pairCodeFromHash();
  const loginHref = pairCode
    ? `/auth/login?pair=${pairCode}`
    : window.location.hash.startsWith("#/devices")
      ? "/auth/login?devices=true"
      : "/auth/login";
  useEffect(() => {
    if (pairCode && !reason) {
      window.location.replace(loginHref);
    }
  }, [pairCode, reason, loginHref]);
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
            <a href={loginHref} onClick={rememberDraft}>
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

function Navigation({ pages }: { pages: Page[] }) {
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
    </Sidebar>
  );
}

function Console({
  data,
  offline,
  more,
}: {
  data: Snapshot;
  offline: boolean;
  more: ReactNode;
}) {
  const { pathname } = useLocation();
  const { viewer } = data;
  useEffect(() => {
    const draft = sessionStorage.getItem(pendingDraft);
    sessionStorage.removeItem(pendingDraft);
    if (draft && (!window.location.hash || window.location.hash === "#/")) {
      window.location.replace("#/?" + draft);
    }
  }, []);
  const [showIdentity, setShowIdentity] = useState(false);
  const [creating, setCreating] = useState(false);
  const [dark, toggleDark] = useDarkMode();
  const pages: Page[] = [
    {
      path: "/",
      title: "路由规则",
      icon: RouteIcon,
      element: (
        <Reports
          key="mine"
          data={data}
          closeForm={creating ? () => setCreating(false) : undefined}
        />
      ),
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
            path: "/reports",
            title: "全部规则",
            icon: ClipboardList,
            element: <Reports key="all" data={data} history />,
          },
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
            path: "/audit",
            title: "流量审计",
            icon: Activity,
            element: <Audit data={data} />,
          },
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
    {
      path: "/guide",
      title: "使用说明",
      icon: BookOpen,
      element: <Guide data={data} />,
    },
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
      sidebar={<Navigation pages={pages} />}
      header={
        <DashboardHeader>
          <CopyPrompt
            local={viewer.local}
            admin={viewer.admin}
            className="hidden sm:inline-flex"
          />
          {(offline ||
            (viewer.admin &&
              !viewer.local &&
              !(
                data.settings.gateway_endpoint &&
                data.settings.gateway_public_key
              ))) && <Gateway offline={offline} />}
          <ModeToggleButton
            variant="ghost"
            isDarkMode={dark}
            switchToDarkLabel="切换到深色"
            switchToLightLabel="切换到浅色"
            onClick={toggleDark}
          />
          {viewer.local ? (
            <span className="px-2 text-sm font-medium">本机管理员</span>
          ) : (
            <div className="account flex min-w-0 items-center gap-1">
              <Button
                variant="ghost"
                size="sm"
                aria-label="查看当前账号"
                title={viewer.subject}
                className="max-w-20 sm:max-w-64"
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
          <Button onClick={() => setCreating(true)}>
            <Plus aria-hidden />
            新增路由规则
          </Button>
        ) : null
      }
    >
      <div className="page">
        {signOut.isError && (
          <p className="notice" role="alert">
            退出失败，请重试。
          </p>
        )}
        <Routes>
          {pages.map(({ path, element }) => (
            <Route key={path} path={path} element={element} />
          ))}
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
        {more}
      </div>
      {showIdentity && (
        <Identity data={data} close={() => setShowIdentity(false)} />
      )}
    </DashboardShell>
  );
}

function Identity({ data, close }: { data: Snapshot; close: () => void }) {
  const { viewer } = data;
  const tokens = data.agent_tokens ?? 0;
  const revoke = useWrite(() => undefined);
  return (
    <Modal title="当前账号" close={close} busy={revoke.isPending}>
      <Facts
        rows={[
          ["角色", viewer.admin ? "管理员" : "普通用户"],
          ["账号标识", <bdi className="font-mono">{viewer.subject}</bdi>],
          ["AI 口令", tokens ? `${tokens} 个有效` : "无"],
        ]}
      />
      <Failure error={revoke.error} />
      <DialogFooter>
        <Button
          variant="outline"
          disabled={!tokens || revoke.isPending}
          onClick={() => revoke.mutate({ path: "agent-tokens/revoke" })}
        >
          作废全部口令
        </Button>
        <Button variant="outline" onClick={close}>
          关闭
        </Button>
      </DialogFooter>
    </Modal>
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
  const { pathname } = useLocation();
  const section =
    new Map([
      ["/", "mine"],
      ["/reports", "applications"],
      ["/devices", "devices"],
      ["/users", "users"],
      ["/audit", "users"],
      ["/log", "events"],
    ]).get(pathname) ?? "meta";
  const query = useInfiniteQuery({
    queryKey: ["console", section],
    queryFn: ({ pageParam }) => load(section, pageParam),
    initialPageParam: undefined as number | undefined,
    getNextPageParam: (last) =>
      "signedOut" in last
        ? undefined
        : last.next?.[section === "mine" ? "applications" : section],
    retry: 1,
    gcTime: 0,
    refetchInterval: (q) =>
      q.state.data?.pages.some((p) => "signedOut" in p)
        ? false
        : section === "devices"
          ? 5000
          : 15000,
  });
  const pages = query.data?.pages ?? [];
  const data = pages[0];
  if (!data)
    return (
      <p
        className="text-muted-foreground grid min-h-svh place-items-center p-4"
        role={query.isError ? "alert" : "status"}
      >
        {query.isError ? "无法连接服务，稍后会自动重试。" : "正在载入…"}
      </p>
    );
  const ended = pages.find((p): p is SignedOut => "signedOut" in p);
  if (ended) return <Login {...ended} />;
  if ("signedOut" in data) return <Login {...data} />;
  const visible = pages.filter(
    (p): p is Snapshot =>
      "viewer" in p &&
      p.viewer.id === data.viewer.id &&
      p.viewer.admin === data.viewer.admin &&
      p.viewer.local === data.viewer.local,
  );
  const merge = <T extends { id: number }>(items: T[]) =>
    Array.from(new Map(items.map((item) => [item.id, item])).values());
  const combined: Snapshot = {
    ...data,
    users: merge(visible.flatMap((p) => p.users)),
    applications: merge(visible.flatMap((p) => p.applications)),
    events: merge(visible.flatMap((p) => p.events)),
    devices: merge(visible.flatMap((p) => p.devices)),
  };
  // Reset drafts and open dialogs when a different account signs in.
  return (
    <Console
      key={data.viewer.local ? "local" : data.viewer.id}
      data={combined}
      more={
        query.hasNextPage && (
          <div className="flex items-center justify-end gap-3 text-sm">
            <span className="text-muted-foreground">
              当前仅显示已加载的记录
            </span>
            <Button
              size="sm"
              variant="outline"
              disabled={query.isFetching}
              onClick={() => void query.fetchNextPage()}
            >
              加载更多
            </Button>
          </div>
        )
      }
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
