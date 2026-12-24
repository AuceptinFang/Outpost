import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  Button,
  Card,
  CardContent,
  Input,
  TableCell,
} from "@lexmount.com/abyss-ui";
import { api, date, type Snapshot } from "./api";
import { Records, accountHint, useUser } from "./shared";

type AuditResponse = {
  targets: { webhook: boolean; sls: boolean };
  pending: number;
  retrying: number;
  gateway_seen: number | null;
  dropped_packets: number;
  flows: {
    id: number;
    user_id: number;
    window_start: number;
    window_seconds: number;
    dest_ip: string;
    action: "allow" | "deny";
    packets: number;
    bytes: number;
  }[];
};

export function Audit({ data }: { data: Snapshot }) {
  const user = useUser(data);
  const accounts = new Map(data.users.map((u) => [u.id, u]));
  const nameCounts = new Map<string, number>();
  for (const u of data.users) {
    const name = user(u.id);
    nameCounts.set(name, (nameCounts.get(name) ?? 0) + 1);
  }
  const [action, setAction] = useState("");
  const [owner, setOwner] = useState("");
  const [ip, setIp] = useState("");
  const [address, setAddress] = useState("");
  const filter = new URLSearchParams();
  if (action) filter.set("action", action);
  if (owner) filter.set("user_id", owner);
  if (address) filter.set("dest_ip", address);
  const search = filter.toString();
  const query = useQuery<AuditResponse>({
    queryKey: ["audit", data.viewer.id, search],
    queryFn: async () => (await api("/api/v1/audit?" + search, "GET")).json(),
    refetchInterval: 5000,
    retry: false,
    gcTime: 0,
  });
  const report = query.data;
  const gateway = report?.gateway_seen;
  const select =
    "h-9 rounded-md border border-input bg-background px-2 text-sm";
  return (
    <div className="grid min-w-0 gap-4">
      {report && (
        <Card>
          <CardContent className="grid gap-2 text-sm">
            <div className="flex flex-wrap items-center gap-x-6 gap-y-2">
              <span>
                出口上报　
                {!gateway
                  ? "尚未收到"
                  : data.now - gateway > 30
                    ? "已中断"
                    : "正常"}
              </span>
              <span>
                Webhook　{report.targets.webhook ? "已启用" : "未配置"}
              </span>
              <span>SLS　{report.targets.sls ? "已启用" : "未配置"}</span>
              <span>
                待投递 {report.pending} · 重试中 {report.retrying}
              </span>
            </div>
            <p className="text-muted-foreground text-xs">
              按用户、目标 IP 和结果汇总双向数据包。当前窗口{" "}
              {data.settings.audit_minutes} 分钟，保留 7 天，显示最近更新的 200
              条。
            </p>
            {report.dropped_packets > 0 && (
              <p role="alert" className="text-destructive">
                审计缓存容量不足，累计漏记 {report.dropped_packets} 个包。
              </p>
            )}
          </CardContent>
        </Card>
      )}
      <Card className="min-w-0">
        <CardContent className="grid min-w-0 gap-4">
          <form
            className="flex flex-wrap items-center gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              setAddress(ip.trim());
            }}
          >
            <select
              className={select}
              aria-label="审计结果"
              value={action}
              onChange={(e) => setAction(e.target.value)}
            >
              <option value="">全部结果</option>
              <option value="allow">放行</option>
              <option value="deny">拒绝</option>
            </select>
            <select
              className={select + " max-w-48"}
              aria-label="审计用户"
              value={owner}
              onChange={(e) => setOwner(e.target.value)}
            >
              <option value="">全部用户</option>
              {data.users.map((u) => {
                const name = user(u.id);
                const label =
                  (nameCounts.get(name) ?? 0) > 1 && !u.local
                    ? `${name} (${u.subject.length > 12 ? u.subject.slice(0, 8) + "…" : u.subject})`
                    : name;
                return (
                  <option key={u.id} value={u.id}>
                    {label}
                  </option>
                );
              })}
            </select>
            <Input
              className="w-44"
              placeholder="目标 IPv4 地址"
              aria-label="目标 IPv4 地址"
              value={ip}
              onChange={(e) => {
                setIp(e.target.value);
                if (!e.target.value) setAddress("");
              }}
            />
            <Button variant="outline" type="submit">
              查询
            </Button>
          </form>
          {query.isError ? (
            <p role="alert">查询失败，请检查目标 IPv4 地址和服务状态。</p>
          ) : report ? (
            <Records
              key={search}
              items={report.flows}
              head={[
                { label: "窗口起点" },
                { label: "用户", className: "hide-sm" },
                { label: "目标 IP" },
                { label: "结果" },
                { label: "包数", className: "hide-sm" },
                { label: "字节数", className: "hide-sm" },
              ]}
              empty={search ? "没有匹配的流量记录" : "暂无流量记录"}
              row={(f) => (
                <>
                  <TableCell>
                    {date(f.window_start)}
                    <span className="text-muted-foreground block text-xs">
                      {f.window_seconds / 60} 分钟
                    </span>
                  </TableCell>
                  <TableCell className="hide-sm max-w-44 truncate">
                    <bdi
                      title={accountHint(
                        accounts.get(f.user_id),
                        user(f.user_id),
                      )}
                    >
                      {user(f.user_id)}
                    </bdi>
                  </TableCell>
                  <TableCell>
                    {f.dest_ip === "0.0.0.0" ? (
                      <span title="包含超出审计配额的目标和未指定地址">
                        其他目标（汇总）
                      </span>
                    ) : (
                      <span className="font-mono">{f.dest_ip}</span>
                    )}
                  </TableCell>
                  <TableCell
                    className={
                      f.action === "deny" ? "text-destructive" : "text-primary"
                    }
                  >
                    {f.action === "deny" ? "拒绝" : "放行"}
                  </TableCell>
                  <TableCell className="hide-sm">
                    {f.packets.toLocaleString()}
                  </TableCell>
                  <TableCell className="hide-sm">
                    {f.bytes.toLocaleString()}
                  </TableCell>
                </>
              )}
            />
          ) : (
            <p role="status">正在读取审计记录…</p>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
