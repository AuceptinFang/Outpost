import { useState } from "react";
import { useSearchParams } from "react-router";
import {
  Badge,
  Button,
  Card,
  CardHeader,
  CardTitle,
  CardDescription,
  CardContent,
  Input,
  TableCell,
  ToggleGroup,
  ToggleGroupItem,
} from "@lexmount.com/abyss-ui";
import { type Snapshot, type Settings, type Account, useWrite } from "./api";
import { useText } from "./i18n";
import { Confirm, Records, useUser } from "./shared";

export function Preferences({ data }: { data: Snapshot }) {
  const { t, error } = useText();
  const [draft, setDraft] = useState<Settings>();
  const current = draft ?? data.settings;
  const write = useWrite(() => setDraft(undefined));
  function field(
    key: "max_hours" | "default_hours" | "audit_minutes",
    label: string,
    max: number,
  ) {
    return (
      <label className="flex items-center justify-between gap-4 border-t py-4 text-sm">
        <span>{label}</span>
        <div className="flex items-center gap-2">
          <Input
            className="w-24"
            value={current[key] || ""}
            required
            type="number"
            min={1}
            max={max}
            disabled={write.isPending}
            onChange={(e) => {
              const value = Number(e.target.value);
              write.reset();
              setDraft({ ...current, [key]: value });
            }}
          />
          <span className="w-10 text-muted-foreground">
            {t(key === "audit_minutes" ? "minute" : "hour")}
          </span>
        </div>
      </label>
    );
  }
  return (
    <form
      className="grid gap-5"
      onSubmit={(e) => {
        e.preventDefault();
        write.mutate({ path: "settings", method: "PUT", body: current });
      }}
    >
      <Card>
        <CardHeader>
          <CardTitle>{t("policy")}</CardTitle>
          <CardDescription>{t("limitHint")}</CardDescription>
        </CardHeader>
        <CardContent>
          {field("max_hours", t("maxHours"), 24)}
          {field("default_hours", t("defaultHours"), current.max_hours)}
          <div className="border-t pt-4 flex gap-4 justify-between text-sm">
            <span>{t("allowed")}</span>
            <span className="text-muted-foreground">{t("cidrRule")}</span>
          </div>
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>{t("audit")}</CardTitle>
          <CardDescription>{t("windowHint")}</CardDescription>
        </CardHeader>
        <CardContent>{field("audit_minutes", t("window"), 1440)}</CardContent>
      </Card>
      {draft && draft.revision !== data.settings.revision && (
        <p className="notice" role="alert">
          {t("stale")}
        </p>
      )}
      {write.isError && (
        <p className="notice" role="alert">
          {error(write.error)}
        </p>
      )}
      <div className="flex flex-wrap items-center justify-end gap-3">
        {write.isSuccess && (
          <span className="text-sm text-muted-foreground" role="status">
            {t("saved")}
          </span>
        )}
        <Button
          type="button"
          variant="outline"
          disabled={!draft || write.isPending}
          onClick={() => {
            write.reset();
            setDraft(undefined);
          }}
        >
          {t("reset")}
        </Button>
        <Button
          disabled={
            !draft ||
            draft.revision !== data.settings.revision ||
            write.isPending
          }
          type="submit"
        >
          {t(write.isPending ? "saving" : "save")}
        </Button>
      </div>
    </form>
  );
}

export function People({ data }: { data: Snapshot }) {
  const [params, setParams] = useSearchParams();
  const { t, date } = useText();
  const user = useUser(data);
  const [selected, select] = useState<Account>();
  const write = useWrite(() => select(undefined));
  const devices = params.get("tab") === "devices";
  return (
    <Card className="min-w-0">
      <div className="px-6">
        <ToggleGroup
          variant="outline"
          type="single"
          value={devices ? "devices" : "users"}
          onValueChange={(tab) => {
            if (tab) setParams({ tab });
          }}
        >
          <ToggleGroupItem value="users">
            {t("user")} · {data.users.length}
          </ToggleGroupItem>
          <ToggleGroupItem value="devices">
            {t("device")} · {data.devices.length}
          </ToggleGroupItem>
        </ToggleGroup>
      </div>
      <CardContent>
        {devices ? (
          <Records
            items={data.devices}
            head={[t("device"), t("user"), t("registeredAt"), t("revokedAt")]}
            empty={t("noPeople")}
            row={(d) => (
              <>
                <TableCell>#{d.id}</TableCell>
                <TableCell>{user(d.user_id)}</TableCell>
                <TableCell>{date(d.registered_at)}</TableCell>
                <TableCell>{d.revoked_at ? date(d.revoked_at) : "—"}</TableCell>
              </>
            )}
          />
        ) : (
          <Records
            items={data.users}
            head={[t("user"), t("devices"), t("status"), t("action")]}
            empty={t("noPeople")}
            row={(u) => (
              <>
                <TableCell>{user(u.id)}</TableCell>
                <TableCell>
                  {
                    data.devices.filter(
                      (d) => d.user_id === u.id && !d.revoked_at,
                    ).length
                  }
                </TableCell>
                <TableCell>
                  <Badge variant="outline">
                    {t(u.disabled_at ? "disabled" : "enabled")}
                  </Badge>
                </TableCell>
                <TableCell>
                  {u.local ? (
                    "—"
                  ) : (
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => {
                        write.reset();
                        select(u);
                      }}
                    >
                      {t(u.disabled_at ? "enable" : "disable")}
                    </Button>
                  )}
                </TableCell>
              </>
            )}
          />
        )}
      </CardContent>
      {selected && (
        <Confirm
          title={
            t(selected.disabled_at ? "enable" : "disable") +
            " · " +
            user(selected.id)
          }
          description={t("localChange")}
          close={() => select(undefined)}
          confirm={() =>
            write.mutate({
              method: "PUT",
              path: "users/" + selected.id + "/status",
              body: { disabled: selected.disabled_at === null },
            })
          }
          pending={write.isPending}
          failure={write.error}
        />
      )}
    </Card>
  );
}
export function ActivityLog({ data }: { data: Snapshot }) {
  const { t, date } = useText();
  const user = useUser(data);
  return (
    <Card className="min-w-0">
      <CardHeader>
        <CardDescription>{t("logHint")}</CardDescription>
      </CardHeader>
      <CardContent>
        <Records
          items={data.events}
          head={[t("eventTime"), t("user"), t("action"), t("object")]}
          empty={t("emptyLog")}
          row={(e) => (
            <>
              <TableCell>{date(e.occurred_at)}</TableCell>
              <TableCell>{user(e.actor_id)}</TableCell>
              <TableCell>
                {t(
                  e.action === "settings"
                    ? "updated"
                    : e.action === "disabled"
                      ? "disable"
                      : e.action === "enabled"
                        ? "enable"
                        : e.action === "revoked"
                          ? "revoke"
                          : "submitted",
                )}
              </TableCell>
              <TableCell>
                {e.action === "disabled" || e.action === "enabled"
                  ? user(e.object_id)
                  : t(e.action === "settings" ? "settings" : "applications") +
                    " #" +
                    e.object_id}
              </TableCell>
            </>
          )}
        />
      </CardContent>
    </Card>
  );
}
