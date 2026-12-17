import { StrictMode, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  HashRouter,
  Link,
  Route,
  Routes,
  useLocation,
  Navigate,
} from "react-router";
import {
  QueryClient,
  QueryClientProvider,
  useQuery,
} from "@tanstack/react-query";
import {
  Activity,
  ClipboardList,
  LayoutDashboard,
  Plus,
  RefreshCw,
  Settings,
  Users,
} from "lucide-react";
import {
  Button,
  DashboardHeader,
  DashboardShell,
  LanguageMenu,
  ModeToggleButton,
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarGroupLabel,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  Skeleton,
  Toggle,
  TooltipProvider,
  useSidebar,
} from "@lexmount.com/abyss-ui";
import { LanguageContext, languages, useText, type Language } from "./i18n";
import { load } from "./api";
import { Applications, NewReport, Overview } from "./reports";
import { People, ActivityLog, Preferences } from "./admin";
import "./style.css";

const pages = [
  { name: "overview", path: "/", icon: LayoutDashboard },
  { name: "applications", path: "/applications", icon: ClipboardList },
  { name: "people", path: "/people", icon: Users },
  { name: "events", path: "/events", icon: Activity },
  { name: "settings", path: "/settings", icon: Settings },
] as const;
function Navigation({ version }: { version?: string }) {
  const { t } = useText();
  const { pathname } = useLocation();
  const { setOpenMobile } = useSidebar();
  const close = () => setOpenMobile(false);
  return (
    <Sidebar variant="inset">
      <SidebarHeader>
        <Link
          to="/"
          onClick={close}
          className="flex items-center gap-2.5 p-2 font-semibold tracking-tight"
        >
          <svg
            viewBox="0 0 32 36"
            fill="none"
            className="size-8 text-ring"
            aria-hidden="true"
          >
            <path
              d="M16 2 30 10v16l-14 8-14-8V10z"
              stroke="currentColor"
              strokeWidth="2.5"
            />
            <path d="M9 13h14l-3 5 2 7-6-3-6 3 2-7z" fill="currentColor" />
          </svg>
          Outpost
        </Link>
      </SidebarHeader>
      <SidebarContent>
        {(["workspace", "admin"] as const).map((key, i) => (
          <SidebarGroup key={key}>
            <SidebarGroupLabel>{t(key)}</SidebarGroupLabel>
            <SidebarMenu>
              {pages
                .slice(i ? 2 : 0, i ? pages.length : 2)
                .map(({ name, path, icon: Icon }) => (
                  <SidebarMenuItem key={path}>
                    <SidebarMenuButton asChild isActive={pathname === path}>
                      <Link
                        to={path}
                        onClick={close}
                        aria-current={pathname === path ? "page" : undefined}
                      >
                        <Icon />
                        {t(name)}
                      </Link>
                    </SidebarMenuButton>
                  </SidebarMenuItem>
                ))}
            </SidebarMenu>
          </SidebarGroup>
        ))}
      </SidebarContent>
      <SidebarFooter className="p-4 text-sm">
        <div className="flex items-center gap-2">
          {t("operator")}{" "}
          <small className="ml-auto text-muted-foreground">
            {version && "v" + version}
          </small>
        </div>
        <div className="text-muted-foreground text-xs">{t("local")}</div>
      </SidebarFooter>
    </Sidebar>
  );
}

function Console({ setLang }: { setLang: (val: Language) => void }) {
  const { t, lang } = useText();
  const { pathname } = useLocation();
  const page = pages.find((p) => p.path === pathname) ?? pages[0];
  const [dark, setDark] = useState(() =>
    localStorage.theme
      ? localStorage.theme === "dark"
      : matchMedia("(prefers-color-scheme: dark)").matches,
  );
  const [auto, setAuto] = useState(() => localStorage.autoRefresh !== "false");
  const [create, setCreate] = useState(false);
  const query = useQuery({
    queryKey: ["console"],
    queryFn: load,
    retry: 1,
    refetchInterval: auto ? 15000 : false,
  });
  const data = query.data;
  useEffect(() => {
    document.documentElement.classList.toggle("dark", dark);
    localStorage.theme = dark ? "dark" : "light";
  }, [dark]);
  useEffect(() => {
    document.documentElement.lang = lang;
    localStorage.language = lang;
    document.title = t(page.name) + " · Outpost";
  }, [lang, page.name]);
  const newButton = () => setCreate(true);
  return (
    <DashboardShell
      sidebar={<Navigation version={data?.version} />}
      header={
        <DashboardHeader>
          <Toggle
            variant="outline"
            size="sm"
            aria-label={t("auto")}
            pressed={auto}
            onPressedChange={(on) => {
              setAuto(on);
              localStorage.autoRefresh = String(on);
            }}
          >
            <span
              className={
                auto
                  ? "size-1.5 rounded-full bg-chart-1"
                  : "size-1.5 rounded-full bg-muted-foreground/50"
              }
            />
            {t("auto")}
          </Toggle>
          <Button
            variant="outline"
            size="icon"
            aria-label={t("refresh")}
            disabled={query.isFetching}
            onClick={() => void query.refetch()}
          >
            <RefreshCw className={query.isFetching ? "animate-spin" : ""} />
          </Button>
          <LanguageMenu
            value={lang}
            options={languages}
            triggerLabel={t("language")}
            menuLabel={t("language")}
            onValueChange={(v) => setLang(v as Language)}
          />
          <ModeToggleButton
            isDarkMode={dark}
            switchToDarkLabel={t("dark")}
            switchToLightLabel={t("light")}
            onClick={() => setDark((v) => !v)}
          />
        </DashboardHeader>
      }
      title={t(page.name)}
      headerAction={
        data && (pathname === "/" || pathname === "/applications") ? (
          <Button onClick={newButton}>
            <Plus />
            {t("new")}
          </Button>
        ) : null
      }
    >
      {query.isError && (
        <p className="notice px-6" role="alert">
          {t("unavailable")}
        </p>
      )}
      {data ? (
        <div className="page">
          <Routes>
            <Route path="/" element={<Overview data={data} />} />
            <Route
              path="/applications"
              element={<Applications data={data} />}
            />
            <Route path="/people" element={<People data={data} />} />
            <Route path="/events" element={<ActivityLog data={data} />} />
            <Route path="/settings" element={<Preferences data={data} />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
          {create && <NewReport data={data} close={() => setCreate(false)} />}
        </div>
      ) : (
        query.isPending && (
          <div className="page">
            <Skeleton className="h-32" />
            <Skeleton className="h-72" />
          </div>
        )
      )}
    </DashboardShell>
  );
}
const cache = new QueryClient();
function App() {
  const [lang, setLang] = useState<Language>(
    () =>
      languages.find((x) => x.value === localStorage.language)?.value ?? "zh",
  );
  return (
    <LanguageContext.Provider value={lang}>
      <Console setLang={setLang} />
    </LanguageContext.Provider>
  );
}
createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <QueryClientProvider client={cache}>
      <HashRouter>
        <TooltipProvider>
          <App />
        </TooltipProvider>
      </HashRouter>
    </QueryClientProvider>
  </StrictMode>,
);
