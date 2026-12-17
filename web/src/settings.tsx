import { useState } from "react";
import {
  Button,
  Card,
  CardContent,
  CardFooter,
  Input,
} from "@lexmount.com/abyss-ui";
import { type Settings, type Snapshot, useWrite } from "./api";
import { Failure } from "./shared";

type NumberField = "max_hours" | "default_hours" | "sync_seconds";

export function Preferences({ data }: { data: Snapshot }) {
  const [draft, setDraft] = useState<Settings>();
  const current = draft ?? data.settings;
  const stale =
    draft !== undefined && draft.revision !== data.settings.revision;
  const write = useWrite(() => setDraft(undefined));
  const field = (key: NumberField, label: string, max: number) => (
    <div className="flex items-center justify-between gap-4 py-4 text-sm first:pt-0">
      <label htmlFor={key} className="font-medium">
        {label}
      </label>
      <div className="text-muted-foreground flex items-center gap-2">
        <Input
          id={key}
          className="text-foreground w-24"
          value={current[key] || ""}
          required
          type="number"
          min={key === "sync_seconds" ? 5 : 1}
          max={max}
          disabled={write.isPending}
          onChange={(e) => {
            write.reset();
            setDraft({ ...current, [key]: Number(e.target.value) });
          }}
        />
        {key === "sync_seconds" ? "秒" : "小时"}
      </div>
    </div>
  );
  return (
    <form
      className="max-w-2xl"
      onSubmit={(e) => {
        e.preventDefault();
        write.mutate({ path: "settings", method: "PUT", body: current });
      }}
    >
      <Card>
        <CardContent className="divide-y">
          {field("max_hours", "单次最长时长", 24)}
          {field("default_hours", "默认有效时长", current.max_hours)}
          {!data.viewer.local && (
            <>
              {field("sync_seconds", "客户端同步周期", 120)}
              <label className="flex items-center justify-between gap-4 py-4 text-sm font-medium">
                允许注册新设备
                <input
                  type="checkbox"
                  className="size-4 accent-primary"
                  checked={current.enrollment_open}
                  disabled={write.isPending}
                  onChange={(e) => {
                    write.reset();
                    setDraft({ ...current, enrollment_open: e.target.checked });
                  }}
                />
              </label>
              <div className="grid gap-4 pt-4">
                <label className="field">
                  网关地址
                  <Input
                    value={current.gateway_endpoint}
                    placeholder="gateway.example.com:51820"
                    autoComplete="off"
                    disabled={write.isPending}
                    onChange={(e) => {
                      write.reset();
                      setDraft({
                        ...current,
                        gateway_endpoint: e.target.value.trim(),
                      });
                    }}
                  />
                </label>
                <label className="field">
                  网关公钥
                  <Input
                    value={current.gateway_public_key}
                    className="font-mono"
                    placeholder="WireGuard 公钥（Base64）"
                    autoComplete="off"
                    disabled={write.isPending}
                    onChange={(e) => {
                      write.reset();
                      setDraft({
                        ...current,
                        gateway_public_key: e.target.value.trim(),
                      });
                    }}
                  />
                </label>
                <p className="text-muted-foreground text-xs">
                  网关信息会同步给已绑定设备。请勿填写私钥。留空两项可取消登记。
                </p>
              </div>
            </>
          )}
        </CardContent>
        <CardFooter className="flex-wrap justify-end gap-3 border-t">
          {stale ? (
            <p className="notice mr-auto" role="alert">
              设置已在别处修改。
              <Button
                type="button"
                variant="link"
                size="sm"
                onClick={() => setDraft(undefined)}
              >
                载入最新设置
              </Button>
            </p>
          ) : (
            <Failure error={write.error} />
          )}
          {write.isSuccess && !draft && (
            <span className="text-muted-foreground text-sm" role="status">
              已保存
            </span>
          )}
          <Button disabled={!draft || stale || write.isPending} type="submit">
            {write.isPending ? "保存中…" : "保存设置"}
          </Button>
        </CardFooter>
      </Card>
    </form>
  );
}
