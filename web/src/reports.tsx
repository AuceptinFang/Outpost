import { type ReactNode, useState } from "react";
import { useSearchParams } from "react-router";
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
  states,
  status,
  useWrite,
} from "./api";
import {
  type Column,
  Confirm,
  Facts,
  Failure,
  Modal,
  Records,
  useUser,
} from "./shared";

const filters = ["all", "valid", "expired", "revoked"] as const;
type Filter = (typeof filters)[number];
const badges = {
  valid: "default",
  expired: "outline",
  revoked: "secondary",
} as const;

export function Reports({ data }: { data: Snapshot }) {
  const user = useUser(data);
  const owners = data.viewer.admin && !data.viewer.local;
  const [params, setParams] = useSearchParams();
  const [search, setSearch] = useState("");
  const [detail, setDetail] = useState<number>();
  const requested = params.get("status") as Filter;
  const filter = filters.includes(requested) ? requested : "all";
  const count = (f: Filter) =>
    f === "all"
      ? data.applications.length
      : data.applications.filter((r) => status(r, data.now) === f).length;
  const q = search.trim().toLowerCase();
  const records = data.applications.filter(
    (r) =>
      (filter === "all" || status(r, data.now) === filter) &&
      (!q ||
        [...r.targets, r.reason, owners ? user(r.user_id) : ""].some((s) =>
          s.toLowerCase().includes(q),
        )),
  );
  const head: Column[] = [
    { label: "目标网段" },
    ...(owners ? [{ label: "提交人", className: "hide-sm" }] : []),
    { label: "理由", className: "hide-sm" },
    { label: "到期时间" },
    { label: "状态" },
  ];
  const selected = data.applications.find((r) => r.id === detail);
  return (
    <Card className="min-w-0">
      {data.applications.length > 0 && (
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
            placeholder="搜索"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="h-8 sm:ml-auto sm:max-w-64"
          />
        </div>
      )}
      <CardContent>
        <Records
          key={filter + q}
          items={records}
          head={head}
          empty={data.applications.length ? "没有符合条件的报备" : "暂无报备单"}
          row={(r) => {
            const state = status(r, data.now);
            return (
              <>
                <TableCell>
                  <button
                    className="text-primary font-mono hover:underline"
                    onClick={() => setDetail(r.id)}
                  >
                    {r.targets[0] ?? "#" + r.id}
                  </button>
                  {r.targets.length > 1 && (
                    <span className="text-muted-foreground ml-1.5 text-xs">
                      +{r.targets.length - 1}
                    </span>
                  )}
                </TableCell>
                {owners && (
                  <TableCell className="hide-sm max-w-40 truncate">
                    <bdi title={user(r.user_id)}>{user(r.user_id)}</bdi>
                  </TableCell>
                )}
                <TableCell className="hide-sm max-w-72 truncate">
                  {r.reason}
                </TableCell>
                <TableCell>{date(r.expires_at)}</TableCell>
                <TableCell>
                  <Status state={state} />
                </TableCell>
              </>
            );
          }}
        />
      </CardContent>
      {selected && (
        <Details
          data={data}
          item={selected}
          close={() => setDetail(undefined)}
        />
      )}
    </Card>
  );
}

function Status({ state }: { state: State }) {
  return <Badge variant={badges[state]}>{states[state]}</Badge>;
}

export function NewReport({
  data,
  close,
}: {
  data: Snapshot;
  close: () => void;
}) {
  const write = useWrite(close);
  const [accepted, setAccepted] = useState(false);
  return (
    <Modal title="新建报备" close={close} busy={write.isPending}>
      <form
        className="grid gap-5"
        onSubmit={(e) => {
          e.preventDefault();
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
          目标网段
          <Input
            name="targets"
            required
            maxLength={2500}
            placeholder="192.0.2.0/24, 198.51.100.8/32"
            className="font-mono"
          />
        </label>
        <label className="field">
          报备理由
          <textarea
            required
            name="reason"
            rows={3}
            maxLength={500}
            className="control"
          />
        </label>
        <label className="field">
          有效时长（小时）
          <Input
            required
            type="number"
            name="hours"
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
            required
            checked={accepted}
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
            {write.isPending ? "提交中…" : "提交报备"}
          </Button>
        </DialogFooter>
      </form>
    </Modal>
  );
}

function Details({
  data,
  item: r,
  close,
}: {
  data: Snapshot;
  item: Report;
  close: () => void;
}) {
  const user = useUser(data);
  const own = data.viewer.local
    ? data.users.some((u) => u.id === r.user_id && u.local)
    : data.viewer.id === r.user_id;
  const [confirm, setConfirm] = useState(false);
  const write = useWrite(close);
  const state = status(r, data.now);
  if (confirm && own && state === "valid")
    return (
      <Confirm
        title={"撤销报备 #" + r.id}
        description="撤销后立即失效。"
        action="确认撤销"
        close={() => setConfirm(false)}
        pending={write.isPending}
        failure={write.error}
        confirm={() =>
          write.mutate({ path: "applications/" + r.id + "/revoke" })
        }
      />
    );
  const rows: [string, ReactNode][] = [
    ["目标网段", <span className="font-mono">{r.targets.join("\n")}</span>],
    ["理由", r.reason],
    ["提交时间", date(r.submitted_at)],
    ["到期时间", date(r.expires_at)],
  ];
  if (data.viewer.admin)
    rows.splice(1, 0, ["提交人", <bdi>{user(r.user_id)}</bdi>]);
  if (r.invalidated_at) rows.push(["撤销时间", date(r.invalidated_at)]);
  rows.push(["协议版本", r.agreement_version]);
  return (
    <Modal
      title={
        <>
          报备 #{r.id} <Status state={state} />
        </>
      }
      close={close}
    >
      <Facts rows={rows} />
      <DialogFooter>
        <Button variant="outline" onClick={close}>
          关闭
        </Button>
        {own && state === "valid" && (
          <Button variant="destructive" onClick={() => setConfirm(true)}>
            撤销报备
          </Button>
        )}
      </DialogFooter>
    </Modal>
  );
}
