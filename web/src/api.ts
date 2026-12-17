import { useMutation, useQueryClient } from "@tanstack/react-query";

export type Settings = {
  max_hours: number;
  default_hours: number;
  audit_minutes: number;
  revision: number;
};
export type Report = {
  id: number;
  user_id: number;
  targets: string[];
  reason: string;
  submitted_at: number;
  expires_at: number;
  invalidated_at: number | null;
  agreement_version: string;
};
export type Account = {
  id: number;
  subject: string;
  local: boolean;
  disabled_at: number | null;
};
export type Device = {
  id: number;
  user_id: number;
  registered_at: number;
  revoked_at: number | null;
};
export type Event = {
  id: number;
  actor_id: number;
  occurred_at: number;
  object_id: number;
  action: "settings" | "submitted" | "revoked" | "disabled" | "enabled";
};
export type Snapshot = {
  now: number;
  version: string;
  agreement: string;
  settings: Settings;
  applications: Report[];
  users: Account[];
  devices: Device[];
  events: Event[];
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
export const date = (seconds: number) => stamp.format(seconds * 1000);
export function remaining(seconds: number) {
  const minutes = Math.max(1, Math.ceil(seconds / 60));
  if (minutes < 60) return minutes + " 分钟";
  const rest = minutes % 60;
  return Math.floor(minutes / 60) + " 小时" + (rest ? " " + rest + " 分" : "");
}

/** Server error codes, as returned in the response body. */
const errors: Record<string, string> = {
  invalidSettings: "默认时长不能超过单次最长时长，且最长不超过 24 小时。",
  invalidHours: "有效时长超出当前允许的范围。",
  invalidReason: "请填写 1 至 500 字的理由。",
  invalidCidr: "请填写非私网 IPv4 的网络起始地址，前缀为 /24 至 /32。",
  agreementRequired: "请先勾选使用承诺。",
  stale: "记录已被修改，请重试。",
  forbidden: "本机管理员账号不可用。",
};
export const message = (e: unknown) =>
  (e instanceof Error && errors[e.message]) ||
  "操作没有完成，请检查本机服务后重试。";

async function api(path: string, method: string, body?: unknown) {
  const response = await fetch("/api/v1/" + path, {
    method,
    headers: {
      "X-Outpost-Console": "1",
      ...(body ? { "Content-Type": "application/json" } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
    cache: "no-store",
    signal: AbortSignal.timeout(10000),
  });
  if (!response.ok) throw new Error(await response.text());
  return response;
}
export async function load(): Promise<Snapshot> {
  return (await api("console", "GET")).json();
}
export function useWrite(onDone: () => void) {
  const cache = useQueryClient();
  return useMutation({
    mutationFn: ({
      path,
      method = "POST",
      body,
    }: {
      path: string;
      method?: "POST" | "PUT";
      body?: unknown;
    }) => api(path, method, body),
    onSuccess: async () => {
      await cache.invalidateQueries({ queryKey: ["console"] });
      onDone();
    },
  });
}
