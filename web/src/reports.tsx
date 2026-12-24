import { type ReactNode, useEffect, useState } from "react";
import { Link, useLocation, useSearchParams } from "react-router";
import { CircleCheck, ClipboardList, Route } from "lucide-react";
import {
  Badge,
  Button,
  Card,
  CardContent,
  DialogFooter,
  Input,
  TableCell,
  ToggleGroup,
  ToggleGroupItem,
} from "@lexmount.com/abyss-ui";
import {
  type Report,
  type Snapshot,
  type State,
  date,
  entries,
  states,
  status,
  useWrite,
} from "./api";
import {
  type Column,
  Confirm,
  Facts,
  Failure,
  Hint,
  Modal,
  Records,
  accountHint,
  useUser,
} from "./shared";

const filters = ["all", "valid", "expired", "revoked"] as const;
type Filter = (typeof filters)[number];
const badges = {
  valid: "default",
  expired: "outline",
  revoked: "secondary",
} as const;

export function Reports({
  data,
  history = false,
}: {
  data: Snapshot;
  history?: boolean;
}) {
  const user = useUser(data);
  const accounts = new Map(data.users.map((u) => [u.id, u]));
  const owners = history && data.viewer.admin && !data.viewer.local;
  const applications =
    owners || data.viewer.local
      ? data.applications
      : data.applications.filter((r) => r.user_id === data.viewer.id);
  const EmptyIcon = history ? ClipboardList : Route;
  const [params, setParams] = useSearchParams();
  const location = useLocation();
  const [search, setSearch] = useState("");
  const [detail, setDetail] = useState<{ id: number; revoke?: boolean }>();
  const [saved, setSaved] = useState(false);
  const creating = !history && params.get("new") === "1";
  const closeForm = () => {
    const next = new URLSearchParams(params);
    next.delete("new");
    setParams(next, { replace: true });
  };
  useEffect(() => {
    if (creating) setSaved(false);
  }, [creating]);
  useEffect(() => {
    if (!saved) return;
    const timer = window.setTimeout(() => setSaved(false), 5000);
    return () => window.clearTimeout(timer);
  }, [saved]);
  const resetFilters = () => {
    setSearch("");
    setParams({}, { replace: true });
  };
  const requested = params.get("status") as Filter;
  const filter = filters.includes(requested) ? requested : "all";
  const count = (f: Filter) =>
    f === "all"
      ? applications.length
      : applications.filter((r) => status(r, data.now) === f).length;
  const q = search.trim().toLowerCase();
  const records = applications.filter(
    (r) =>
      (filter === "all" || status(r, data.now) === filter) &&
      (!q ||
        [
          ...entries(r),
          ...r.targets,
          r.reason,
          ...(owners
            ? [user(r.user_id), accounts.get(r.user_id)?.subject ?? ""]
            : []),
        ].some((s) => s.toLowerCase().includes(q))),
  );
  const head: Column[] = [
    { label: "路由目标" },
    ...(owners ? [{ label: "提交人", className: "hide-sm" }] : []),
    { label: "用途", className: "hide-sm" },
    { label: "到期时间" },
    { label: "状态" },
    ...(owners ? [{ label: "操作" }] : []),
  ];
  const selected = applications.find((r) => r.id === detail?.id);
  return (
    <>
      {saved && (
        <div role="status" className="flex items-center gap-2 text-sm">
          <CircleCheck aria-hidden className="size-4 shrink-0 text-primary" />
          路由规则已保存。
        </div>
      )}
      <Card className="min-w-0">
        {applications.length === 0 ? (
          <CardContent className="grid justify-items-center gap-2 py-12 text-center text-sm">
            <EmptyIcon
              aria-hidden
              className="text-muted-foreground mb-2 size-8"
              strokeWidth={1.5}
            />
            <p className="font-medium">暂无路由规则</p>
            {!history && (
              <Button variant="link" asChild>
                <Link to="/guide">查看使用说明</Link>
              </Button>
            )}
          </CardContent>
        ) : (
          <>
            <div className="card-toolbar flex flex-wrap items-center gap-3 px-6">
              <ToggleGroup
                type="single"
                variant="outline"
                size="sm"
                aria-label="按状态筛选"
                value={filter}
                onValueChange={(f) => {
                  if (f) setParams(f === "all" ? {} : { status: f });
                }}
              >
                {filters.map((f) => (
                  <ToggleGroupItem key={f} value={f} className="gap-1.5 px-3">
                    {f === "all" ? "全部" : states[f]}
                    <span className="text-muted-foreground tabular-nums">
                      {count(f)}
                    </span>
                  </ToggleGroupItem>
                ))}
              </ToggleGroup>
              <Input
                type="search"
                aria-label="搜索"
                placeholder={
                  owners ? "搜索目标、用途或提交人" : "搜索目标或用途"
                }
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                className="h-8 sm:ml-auto sm:max-w-64"
              />
            </div>
            <CardContent>
              <Records
                key={location.key + q}
                items={records}
                head={head}
                empty={
                  <div className="grid justify-items-center gap-1">
                    没有符合条件的路由规则
                    <Button variant="link" onClick={resetFilters}>
                      清除筛选
                    </Button>
                  </div>
                }
                row={(r) => {
                  const state = status(r, data.now);
                  const items = entries(r);
                  return (
                    <>
                      <TableCell className="max-w-64 truncate">
                        <button
                          className="text-primary font-mono hover:underline"
                          onClick={() => setDetail({ id: r.id })}
                        >
                          {items[0] ?? "#" + r.id}
                        </button>
                        {items.length > 1 && (
                          <span className="text-muted-foreground ml-1.5 text-xs">
                            +{items.length - 1}
                          </span>
                        )}
                      </TableCell>
                      {owners && (
                        <TableCell className="hide-sm max-w-40 truncate">
                          <bdi
                            title={accountHint(
                              accounts.get(r.user_id),
                              user(r.user_id),
                            )}
                          >
                            {user(r.user_id)}
                          </bdi>
                        </TableCell>
                      )}
                      <TableCell className="hide-sm max-w-72 truncate">
                        {r.reason}
                      </TableCell>
                      <TableCell>{date(r.expires_at)}</TableCell>
                      <TableCell>
                        <Status state={state} />
                      </TableCell>
                      {owners && (
                        <TableCell>
                          {state === "valid" ? (
                            <Button
                              size="sm"
                              variant="outline"
                              onClick={() =>
                                setDetail({ id: r.id, revoke: true })
                              }
                            >
                              撤销
                            </Button>
                          ) : (
                            <span className="text-muted-foreground">—</span>
                          )}
                        </TableCell>
                      )}
                    </>
                  );
                }}
              />
            </CardContent>
          </>
        )}
        {selected && (
          <Details
            data={data}
            item={selected}
            directRevoke={!!detail?.revoke}
            close={() => setDetail(undefined)}
          />
        )}
      </Card>
      {creating && (
        <NewRule
          key={data.agreement}
          data={data}
          close={closeForm}
          onSaved={() => {
            resetFilters();
            setSaved(true);
          }}
        />
      )}
    </>
  );
}

function Status({ state }: { state: State }) {
  return <Badge variant={badges[state]}>{states[state]}</Badge>;
}

function NewRule({
  data,
  close,
  onSaved,
}: {
  data: Snapshot;
  close: () => void;
  onSaved: () => void;
}) {
  const write = useWrite(onSaved);
  const [accepted, setAccepted] = useState(false);
  return (
    <Modal title="新增路由规则" close={close} busy={write.isPending}>
      <form
        className="grid gap-5"
        onChange={() => {
          if (write.isError) write.reset();
        }}
        onSubmit={(e) => {
          e.preventDefault();
          if (write.isPending || !accepted) return;
          const f = new FormData(e.currentTarget);
          write.mutate({
            path: "applications",
            body: {
              targets: f.get("targets"),
              reason: f.get("reason"),
              hours: Number(f.get("hours")),
              accepted_version: accepted ? data.agreement : "",
            },
          });
        }}
      >
        <label className="field">
          路由目标
          <Input
            name="targets"
            disabled={write.isPending}
            autoFocus
            spellCheck={false}
            required
            maxLength={2500}
            placeholder="192.0.2.0/24, example.com"
            className="font-mono"
          />
          <Hint>
            公网 IPv4 地址、网段（/24 至 /32）或域名，用英文逗号分隔。
          </Hint>
        </label>
        <label className="field">
          用途
          <textarea
            required
            name="reason"
            disabled={write.isPending}
            rows={3}
            maxLength={500}
            className="control"
            placeholder="说明访问用途，可附工单号"
          />
        </label>
        <label className="field">
          有效时长（小时，最长 {data.settings.max_hours}）
          <Input
            required
            type="number"
            name="hours"
            disabled={write.isPending}
            min="1"
            max={data.settings.max_hours}
            defaultValue={data.settings.default_hours}
            className="w-28"
          />
        </label>
        <label className="flex items-start gap-2 text-sm">
          <input
            className="accent-primary mt-1 shrink-0"
            type="checkbox"
            autoComplete="off"
            required
            checked={accepted}
            disabled={write.isPending}
            onChange={(e) => setAccepted(e.target.checked)}
          />
          我已了解流量将被审计，承诺不开展未经授权的渗透活动。
        </label>
        <Failure error={write.error} />
        <DialogFooter>
          <Button
            variant="outline"
            type="button"
            onClick={close}
            disabled={write.isPending}
          >
            取消
          </Button>
          <Button type="submit" disabled={!accepted || write.isPending}>
            {write.isPending ? "保存中…" : "保存规则"}
          </Button>
        </DialogFooter>
      </form>
    </Modal>
  );
}

function Details({
  data,
  item: r,
  directRevoke,
  close,
}: {
  data: Snapshot;
  item: Report;
  directRevoke: boolean;
  close: () => void;
}) {
  const user = useUser(data);
  const own = data.viewer.local
    ? data.users.some((u) => u.id === r.user_id && u.local)
    : data.viewer.id === r.user_id;
  const [confirm, setConfirm] = useState(directRevoke);
  const write = useWrite(close);
  const state = status(r, data.now);
  const targets = entries(r);
  const canRevoke = (own || data.viewer.admin) && state === "valid";
  if (confirm && canRevoke) {
    const summary =
      targets.length > 1
        ? `「${targets[0]}」等 ${targets.length} 个目标`
        : `「${targets[0] ?? "#" + r.id}」`;
    return (
      <Confirm
        title={"撤销路由规则 #" + r.id}
        description={
          own
            ? `将撤销${summary}。`
            : `将撤销用户「${user(r.user_id)}」提交的规则，涉及${summary}。该用户的所有设备都会同步此变更。`
        }
        action="确认撤销"
        close={directRevoke ? close : () => setConfirm(false)}
        pending={write.isPending}
        failure={write.error}
        confirm={() =>
          write.mutate({ path: "applications/" + r.id + "/revoke" })
        }
      />
    );
  }
  const hosts = r.hosts ?? [];
  const typed = targets.slice(hosts.length);
  const rows: [string, ReactNode][] = [
    ...hosts.map((h): [string, ReactNode] => [
      "域名",
      <span className="font-mono">
        {h.name}
        <span className="text-muted-foreground">
          {"\n解析为 " + h.addresses.join(", ")}
        </span>
      </span>,
    ]),
    ...(typed.length
      ? [
          [
            "路由目标",
            <span className="font-mono">{typed.join("\n")}</span>,
          ] as [string, ReactNode],
        ]
      : []),
    ["用途", r.reason],
    ["提交时间", date(r.submitted_at)],
    ["到期时间", date(r.expires_at)],
  ];
  if (data.viewer.admin) {
    const owner = data.users.find((u) => u.id === r.user_id);
    rows.splice(1, 0, [
      "提交人",
      <span>
        <bdi>{user(r.user_id)}</bdi>
        {owner && !owner.local && owner.username && (
          <span className="text-muted-foreground block font-mono text-xs">
            {owner.subject}
          </span>
        )}
      </span>,
    ]);
  }
  if (r.invalidated_at) rows.push(["撤销时间", date(r.invalidated_at)]);
  rows.push(["承诺版本", r.agreement_version]);
  return (
    <Modal
      title={
        <>
          路由规则 #{r.id} <Status state={state} />
        </>
      }
      close={close}
    >
      <Facts rows={rows} />
      <DialogFooter>
        <Button variant="outline" onClick={close}>
          关闭
        </Button>
        {canRevoke && (
          <Button variant="destructive" onClick={() => setConfirm(true)}>
            撤销规则
          </Button>
        )}
      </DialogFooter>
    </Modal>
  );
}
