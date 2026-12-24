import { useCallback } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";

export type Settings = {
  max_hours: number;
  default_hours: number;
  audit_minutes: number;
  enrollment_open: boolean;
  gateway_endpoint: string;
  gateway_public_key: string;
  revision: number;
};
export type Report = {
  id: number;
  user_id: number;
  /** Every block the gateway matches, host addresses included. */
  targets: string[];
  /** Host names as submitted, with the addresses they resolved to then. */
  hosts?: { name: string; addresses: string[] }[];
  reason: string;
  submitted_at: number;
  expires_at: number;
  invalidated_at: number | null;
  agreement_version: string;
};
export type Account = {
  id: number;
  subject: string;
  username?: string | null;
  local: boolean;
  disabled_at: number | null;
};
export type Device = {
  id: number;
  user_id: number;
  name: string;
  platform: string;
  last_sync_at: number | null;
  last_proxy_at: number | null;
  paused: boolean;
  registered_at: number;
  revoked_at: number | null;
};
export type Event = {
  id: number;
  actor_id: number;
  occurred_at: number;
  object_id: number;
  action:
    | "device_added"
    | "device_revoked"
    | "device_logout"
    | "settings"
    | "submitted"
    | "revoked"
    | "disabled"
    | "enabled";
};
export type Viewer = {
  id: number | null;
  subject: string;
  username?: string | null;
  admin: boolean;
  local: boolean;
};
export type Snapshot = {
  viewer: Viewer;
  now: number;
  version: string;
  agreement: string;
  settings: Settings;
  applications: Report[];
  users: Account[];
  devices: Device[];
  events: Event[];
  next?: Partial<Record<string, number | null>>;
};

export type State = "valid" | "expired" | "revoked";
export const states: Record<State, string> = {
  valid: "有效",
  expired: "已过期",
  revoked: "已撤销",
};
export const status = (r: Report, now: number): State =>
  r.invalidated_at !== null
    ? "revoked"
    : r.expires_at <= now
      ? "expired"
      : "valid";

const stamp = new Intl.DateTimeFormat("zh-CN", {
  month: "2-digit",
  day: "2-digit",
  hour: "2-digit",
  minute: "2-digit",
  hour12: false,
});
/** What a report covers, as submitted: host names, then the blocks typed in. */
export function entries(r: Report) {
  const hosts = r.hosts ?? [];
  const resolved = new Set(
    hosts.flatMap((h) =>
      h.addresses.map((a) => a + (a.includes(":") ? "/128" : "/32")),
    ),
  );
  return [
    ...hosts.map((h) => h.name),
    ...r.targets.filter((t) => !resolved.has(t)),
  ];
}
export const date = (seconds: number) => stamp.format(seconds * 1000);
export function remaining(seconds: number) {
  const minutes = Math.max(1, Math.ceil(seconds / 60));
  if (minutes < 60) return minutes + " 分钟";
  const rest = minutes % 60;
  return Math.floor(minutes / 60) + " 小时" + (rest ? " " + rest + " 分" : "");
}

/** Server error codes, as returned in the response body. */
const errors: Record<string, string> = {
  invalidPairing: "配对码无效、已过期或已被使用。请核对客户端状态。",
  tunnelPoolExhausted: "隧道地址池已满，请联系管理员。",
  invalidGateway:
    "请同时填写有效的出口地址和 32 字节 Base64 公钥，或将两项留空。",
  invalidSettings: "默认时长不能超过单次最长时长，且最长不超过 24 小时。",
  invalidHours: "有效时长超出当前允许的范围。",
  invalidReason: "请填写 1 至 500 字的用途。",
  tooManyTargets: "每次最多报备 128 个目标，其中域名最多 16 个。解析后的目标也不能超过 128 个。",
  targetQuotaExceeded: "该账号最近 24 小时的报备目标将超过 1024 个，请减少目标或稍后再试。",
  submissionRateLimit: "每个账号每分钟最多提交 20 次报备，请稍后再试。",
  invalidCidr:
    "请填写公网 IPv4 地址、网段（/24 至 /32）或域名。网段须用起始地址，不支持 IPv6。",
  unresolvedHost: "域名未解析到 IPv4 地址，请检查域名和 A 记录。",
  privateHost: "域名解析到了私网或保留地址，不能添加。",
  agreementRequired: "请先勾选使用承诺。",
  stale: "记录已被修改，请重试。",
  forbidden: "当前账号没有操作权限。",
};
export const message = (e: unknown) =>
  (e instanceof Error && errors[e.message]) || "操作没有完成，请稍后重试。";

export async function api(path: string, method: string, body?: unknown) {
  const response = await fetch(path, {
    method,
    headers: {
      "X-Outpost-Console": "1",
      ...(body ? { "Content-Type": "application/json" } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
    cache: "no-store",
    signal: AbortSignal.timeout(10000),
  });
  if (response.status === 401) throw new Error("loginRequired");
  if (!response.ok) throw new Error(await response.text());
  return response;
}
export type SignedOut = { signedOut: "login" | "forbidden" | "expired" };

export async function load(
  section: string,
  before?: number,
): Promise<Snapshot | SignedOut> {
  const params = new URLSearchParams({ section });
  if (before != null) params.set("before", String(before));
  try {
    return await (await api("/api/v1/console?" + params, "GET")).json();
  } catch (error) {
    // Replace the previous session's data instead of serving a stale snapshot.
    if (error instanceof Error && error.message === "loginRequired")
      return { signedOut: "login" };
    if (error instanceof Error && error.message === "forbidden")
      return { signedOut: "forbidden" };
    throw error;
  }
}

export function logout() {
  return api("/auth/logout", "POST");
}

export function useEndSession() {
  const cache = useQueryClient();
  return useCallback(
    async (signedOut: SignedOut["signedOut"]) => {
      await cache.cancelQueries({ queryKey: ["console"] });
      cache.removeQueries({ queryKey: ["audit"] });
      cache.setQueriesData(
        { queryKey: ["console"] },
        { pages: [{ signedOut }], pageParams: [undefined] },
      );
    },
    [cache],
  );
}

export function useWrite(onDone: () => void) {
  const cache = useQueryClient();
  const endSession = useEndSession();
  return useMutation({
    gcTime: 0,
    mutationFn: ({
      path,
      method = "POST",
      body,
    }: {
      path: string;
      method?: "POST" | "PUT";
      body?: unknown;
    }) => api("/api/v1/" + path, method, body),
    onError: async (error) => {
      if (error.message === "loginRequired") await endSession("expired");
      if (error.message === "forbidden")
        await cache.invalidateQueries({ queryKey: ["console"] });
    },
    onSuccess: async () => {
      await cache.invalidateQueries({ queryKey: ["console"] });
      onDone();
    },
  });
}

export async function previewDevice(
  code: string,
): Promise<{ name: string; platform: string; public_key: string }> {
  return (await api("/api/v1/devices/preview", "POST", { code })).json();
}
