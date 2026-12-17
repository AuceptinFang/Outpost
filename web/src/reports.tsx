import { useState, lazy, Suspense } from "react";
import { Link, useSearchParams } from "react-router";
import {
  Badge,
  Button,
  Card,
  CardAction,
  CardHeader,
  CardTitle,
  CardDescription,
  CardContent,
  Dialog,
  DialogContent,
  DialogHeader,
  DialogDescription,
  DialogTitle,
  DialogFooter,
  Input,
  TableCell,
  Skeleton,
} from "@lexmount.com/abyss-ui";
import { ArrowUpRight, ClipboardList } from "lucide-react";
import { type Report, type Snapshot, status, useWrite } from "./api";
import { useText } from "./i18n";
import { Confirm, Records, useUser } from "./shared";

const Trend = lazy(() => import("./trend"));
export function Overview({ data }: { data: Snapshot }) {
  const { t } = useText();
  const stats = [
    [
      "current",
      data.applications.filter((r) => status(r, data.now) === "valid").length,
      "/applications?status=valid",
    ],
    ["total", data.applications.length, "/applications"],
    ["users", data.users.length, "/people"],
    [
      "devices",
      data.devices.filter((d) => !d.revoked_at).length,
      "/people?tab=devices",
    ],
  ] as const;
  return (
    <>
      <div className="grid grid-cols-2 gap-3 sm:gap-4 xl:grid-cols-4">
        {stats.map(([k, n, path]) => (
          <Link to={path} key={k}>
            <Card className="bg-gradient-to-t from-ring/5 to-card shadow-xs h-full transition-colors hover:border-ring/60">
              <CardHeader className="px-4 sm:px-6">
                <CardDescription>{t(k)}</CardDescription>
                <CardTitle className="text-3xl font-semibold">{n}</CardTitle>
                <CardAction>
                  <ArrowUpRight className="size-4 text-muted-foreground" />
                </CardAction>
              </CardHeader>
            </Card>
          </Link>
        ))}
      </div>
      {data.applications.length > 0 && (
        <Suspense fallback={<Skeleton className="h-72" />}>
          <Trend data={data} />
        </Suspense>
      )}
      <Applications data={data} recent />
      <div className="grid gap-4 md:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>{t("policy")}</CardTitle>
            <CardAction>
              <Button variant="link" size="sm" asChild>
                <Link to="/settings">{t("settings")}</Link>
              </Button>
            </CardAction>
          </CardHeader>
          <CardContent className="grid gap-3 text-sm">
            <div className="flex gap-3 justify-between">
              <span className="subtle">{t("allowed")}</span>
              <span>{t("cidrRule")}</span>
            </div>
            <div className="flex justify-between">
              <span className="subtle">{t("maxHours")}</span>
              {data.settings.max_hours} {t("hour")}
            </div>
            <div className="flex justify-between">
              <span className="subtle">{t("window")}</span>
              {data.settings.audit_minutes} {t("minute")}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>{t("system")}</CardTitle>
          </CardHeader>
          <CardContent className="grid gap-3 text-sm">
            {["SQLite", t("gateway"), "Webhook · SLS"].map((label, i) => (
              <div className="flex items-center justify-between" key={label}>
                <span>{label}</span>
                <span className="flex items-center gap-2 text-muted-foreground">
                  <span
                    className={
                      i
                        ? "size-2 rounded-full bg-muted-foreground/40"
                        : "size-2 rounded-full bg-chart-3"
                    }
                  />
                  {t(i ? "disconnected" : "connected")}
                </span>
              </div>
            ))}
          </CardContent>
        </Card>
      </div>
    </>
  );
}

export function NewReport({
  data,
  close,
}: {
  data: Snapshot;
  close: () => void;
}) {
  const { t, error } = useText();
  const write = useWrite(close);
  const [accepted, setAccepted] = useState(false);
  return (
    <Dialog
      open
      onOpenChange={(v) => {
        if (!v && !write.isPending) close();
      }}
    >
      <DialogContent className="max-h-[90dvh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>{t("new")}</DialogTitle>
          <DialogDescription>{t("localNote")}</DialogDescription>
        </DialogHeader>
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
            {t("targets")}
            <Input
              autoFocus
              name="targets"
              required
              maxLength={2500}
              placeholder="192.0.2.0/24, 198.51.100.8/32"
              className="font-mono"
            />
            <span className="subtle">
              {t("targetHint")} {t("cidrRule")}
            </span>
          </label>
          <label className="field">
            {t("reason")}
            <textarea
              required
              name="reason"
              rows={3}
              maxLength={500}
              className="control"
              placeholder={t("reasonHint")}
            />
          </label>
          <label className="field">
            {t("duration")} ({t("hour")})
            <Input
              required
              type="number"
              name="hours"
              min="1"
              max={data.settings.max_hours}
              defaultValue={data.settings.default_hours}
            />
          </label>
          <label className="flex gap-2 items-start text-sm">
            <input
              className="mt-1 shrink-0 accent-ring"
              type="checkbox"
              required
              checked={accepted}
              onChange={(e) => setAccepted(e.target.checked)}
            />
            {t("consent")}
          </label>
          {write.error && (
            <p className="notice" role="alert">
              {error(write.error)}
            </p>
          )}
          <DialogFooter>
            <Button
              variant="outline"
              type="button"
              onClick={close}
              disabled={write.isPending}
            >
              {t("cancel")}
            </Button>
            <Button type="submit" disabled={!accepted || write.isPending}>
              {t(write.isPending ? "saving" : "submit")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

export function Applications({
  data,
  recent = false,
}: {
  data: Snapshot;
  recent?: boolean;
}) {
  const { t, date } = useText();
  const names = useUser(data);
  const [detail, setDetail] = useState<number>();
  const [params, setParams] = useSearchParams();
  const [search, setSearch] = useState("");
  const filter = params.get("status") || "all";
  const records = recent
    ? data.applications.slice(0, 5)
    : data.applications.filter(
        (r) =>
          (filter === "all" || filter === status(r, data.now)) &&
          [...r.targets, r.reason, names(r.user_id)].some((s) =>
            s.toLowerCase().includes(search.trim().toLowerCase()),
          ),
      );
  const selected = data.applications.find((r) => r.id === detail);
  return (
    <Card className="min-w-0">
      {recent ? (
        <CardHeader>
          <CardTitle>{t("recent")}</CardTitle>
          <CardAction>
            <Button variant="link" asChild size="sm">
              <Link to="/applications">{t("viewAll")}</Link>
            </Button>
          </CardAction>
        </CardHeader>
      ) : (
        <div className="flex flex-wrap items-center gap-3 px-6">
          <Input
            aria-label={t("search")}
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder={t("search")}
            className="max-w-sm"
          />
          <select
            className="control"
            aria-label={t("filter")}
            value={filter}
            onChange={(e) => setParams({ status: e.target.value })}
          >
            {(["all", "valid", "expired", "revoked"] as const).map((k) => (
              <option value={k} key={k}>
                {t(k)}
              </option>
            ))}
          </select>
          {(filter !== "all" || search) && (
            <Button
              size="sm"
              variant="ghost"
              onClick={() => {
                setSearch("");
                setParams({});
              }}
            >
              {t("clear")}
            </Button>
          )}
        </div>
      )}
      <CardContent className="report-table">
        <Records
          key={filter + search}
          items={records}
          head={[
            t("targets"),
            t("reason"),
            t("user"),
            t("expires"),
            t("status"),
          ]}
          empty={
            data.applications.length ? (
              t("noResults")
            ) : (
              <div className="grid justify-items-center gap-2">
                <ClipboardList strokeWidth={1.5} className="size-7 text-ring" />
                <strong className="text-foreground">{t("empty")}</strong>
                {t("localNote")}
              </div>
            )
          }
          row={(r) => (
            <>
              <TableCell>
                <button
                  className="text-left font-mono hover:underline text-ring"
                  onClick={() => setDetail(r.id)}
                >
                  {r.targets[0] ?? "#" + r.id}
                  {r.targets.length > 1 && " +" + (r.targets.length - 1)}
                </button>
                <div className="text-xs text-muted-foreground mt-1 sm:hidden">
                  {t("expires")} · {date(r.expires_at)}
                </div>
              </TableCell>
              <TableCell className="max-w-56 truncate">{r.reason}</TableCell>
              <TableCell>{names(r.user_id)}</TableCell>
              <TableCell>{date(r.expires_at)}</TableCell>
              <TableCell>
                <Badge
                  variant={
                    status(r, data.now) === "valid" ? "secondary" : "outline"
                  }
                >
                  {t(status(r, data.now))}
                </Badge>
              </TableCell>
            </>
          )}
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

function Details({
  data,
  item: r,
  close,
}: {
  data: Snapshot;
  item: Report;
  close: () => void;
}) {
  const { t, date } = useText();
  const user = useUser(data);
  const [confirm, setConfirm] = useState(false);
  const write = useWrite(close);
  const state = status(r, data.now);
  const rows = [
    [t("user"), user(r.user_id)],
    [t("targets"), r.targets.join(", ")],
    [t("reason"), r.reason],
    [t("submittedAt"), date(r.submitted_at)],
    [t("expires"), date(r.expires_at)],
    [t("version"), r.agreement_version],
  ];
  if (r.invalidated_at) rows.push([t("revokedAt"), date(r.invalidated_at)]);
  if (confirm)
    return (
      <Confirm
        title={t("revoke") + " #" + r.id}
        description={t("revokeHint")}
        close={() => setConfirm(false)}
        pending={write.isPending}
        failure={write.error}
        confirm={() =>
          write.mutate({ path: "applications/" + r.id + "/revoke" })
        }
      />
    );
  return (
    <Dialog
      open
      onOpenChange={(v) => {
        if (!v) close();
      }}
    >
      <DialogContent className="max-h-[90dvh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>
            {t("details")} #{r.id} · {t(state)}
          </DialogTitle>
          <DialogDescription>{t("localNote")}</DialogDescription>
        </DialogHeader>
        <dl className="grid gap-3 text-sm">
          {rows.map(([name, value]) => (
            <div className="grid grid-cols-[7rem_1fr] gap-2" key={name}>
              <dt className="text-muted-foreground">{name}</dt>
              <dd className="whitespace-pre-wrap break-all">{value}</dd>
            </div>
          ))}
        </dl>
        {state === "valid" &&
          data.users.find((u) => u.id === r.user_id)?.local && (
            <DialogFooter>
              <Button variant="destructive" onClick={() => setConfirm(true)}>
                {t("revoke")}
              </Button>
            </DialogFooter>
          )}
      </DialogContent>
    </Dialog>
  );
}
