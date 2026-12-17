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
type Event = {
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
export const status = (r: Report, now: number) =>
  r.invalidated_at !== null
    ? "revoked"
    : r.expires_at <= now
      ? "expired"
      : "valid";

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
