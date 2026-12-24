import { useEffect, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router";
import { useMutation } from "@tanstack/react-query";
import {
  Badge,
  Button,
  Card,
  CardContent,
  DialogFooter,
  Input,
  TableCell,
} from "@lexmount.com/abyss-ui";
import {
  type Device,
  type Snapshot,
  date,
  previewDevice,
  useWrite,
  useEndSession,
} from "./api";
import {
  Confirm,
  Facts,
  Failure,
  Modal,
  Records,
  accountHint,
  useUser,
} from "./shared";

const platform = (id: string) =>
  ({ windows: "Windows", linux: "Linux", macos: "macOS" })[id] ?? id;
function Pair({
  initialCode,
  close,
}: {
  initialCode?: string;
  close: () => void;
}) {
  const [code, setCode] = useState(initialCode ?? "");
  const endSession = useEndSession();
  const lookup = useMutation({
    mutationFn: previewDevice,
    gcTime: 0,
    onError: async (err) => {
      if (err.message === "loginRequired") await endSession("expired");
    },
  });
  const register = useWrite(close);
  const device = lookup.data;
  const busy = lookup.isPending || register.isPending;
  const normalized = code.replace(/[ -]/g, "").toUpperCase();
  const autoLookedUp = useRef(false);
  useEffect(() => {
    if (
      initialCode &&
      !autoLookedUp.current &&
      /^[0-9A-F]{12}$/.test(normalized)
    ) {
      autoLookedUp.current = true;
      lookup.mutate(normalized);
    }
  }, [initialCode, normalized, lookup]);
  return (
    <Modal
      title={device ? "确认设备" : "添加设备"}
      description={
        device
          ? "核对公钥与客户端一致，只确认你本人发起的配对。"
          : "已安装客户端时，在目标设备运行下方命令，再输入终端显示的配对码。"
      }
      close={close}
      busy={busy}
    >
      <form
        className="grid min-w-0 gap-4"
        onSubmit={(e) => {
          e.preventDefault();
          if (!device) lookup.mutate(normalized);
          else
            register.mutate({
              path: "devices/approve",
              body: { code: normalized, public_key: device.public_key },
            });
        }}
      >
        {device ? (
          <Facts
            rows={[
              ["设备名称", <bdi>{device.name}</bdi>],
              ["系统", platform(device.platform)],
              ["设备公钥", <code>{device.public_key}</code>],
            ]}
          />
        ) : (
          <>
            <code className="bg-muted block rounded-md p-3 text-sm break-all select-all">
              outpost-client up --no-browser --server {window.location.origin}
            </code>
            <label className="field">
              配对码
              <Input
                autoFocus
                required
                autoComplete="off"
                spellCheck={false}
                disabled={busy}
                className="font-mono uppercase tracking-wide"
                value={code}
                onChange={(e) => {
                  lookup.reset();
                  setCode(e.target.value);
                }}
                placeholder="XXXX-XXXX-XXXX"
                maxLength={16}
              />
            </label>
          </>
        )}
        <Failure error={lookup.error ?? register.error} />
        <DialogFooter>
          <Button
            type="button"
            variant="outline"
            onClick={close}
            disabled={busy}
          >
            取消
          </Button>
          <Button
            type="submit"
            disabled={busy || !/^[0-9A-F]{12}$/.test(normalized)}
          >
            {device ? "确认绑定" : "核对设备"}
          </Button>
        </DialogFooter>
      </form>
    </Modal>
  );
}

export function Devices({ data }: { data: Snapshot }) {
  const [searchParams, setSearchParams] = useSearchParams();
  const rawCode = searchParams.get("code")?.replace(/[ -]/g, "").toUpperCase();
  const urlCode =
    rawCode && /^[0-9A-F]{12}$/.test(rawCode) ? rawCode : undefined;
  const [adding, setAdding] = useState(false);
  const [selected, setSelected] = useState<Device>();
  const user = useUser(data);
  const write = useWrite(() => setSelected(undefined));
  const closePair = () => {
    setAdding(false);
    if (searchParams.has("code")) {
      const next = new URLSearchParams(searchParams);
      next.delete("code");
      setSearchParams(next, { replace: true });
    }
  };
  const showPair = adding || Boolean(urlCode && data.settings.enrollment_open);
  return (
    <>
      <div className="flex flex-wrap items-center justify-end gap-3">
        {!data.settings.enrollment_open && (
          <p className="text-muted-foreground mr-auto text-sm">
            管理员已暂停新设备注册。
          </p>
        )}
        <Button
          disabled={!data.settings.enrollment_open}
          onClick={() => setAdding(true)}
        >
          添加设备
        </Button>
      </div>
      <Card className="min-w-0">
        <CardContent>
          <Records
            items={data.devices}
            head={[
              { label: "设备" },
              ...(data.viewer.admin
                ? [{ label: "所属账号", className: "hide-sm" }]
                : []),
              { label: "授权状态" },
              { label: "最近同步", className: "hide-sm" },
              { label: "最近代理活动", className: "hide-sm" },
              { label: "操作" },
            ]}
            empty={
              <>
                暂无已绑定设备。
                <Link className="text-primary hover:underline" to="/guide">
                  安装客户端
                </Link>
              </>
            }
            row={(d) => (
              <>
                <TableCell className="max-w-44">
                  <bdi className="block truncate font-medium" title={d.name}>
                    {d.name || "#" + d.id}
                  </bdi>
                  <span className="text-muted-foreground text-xs">
                    {platform(d.platform)} · #{d.id}
                  </span>
                  {data.viewer.admin && (
                    <bdi className="text-muted-foreground block truncate text-xs sm:hidden">
                      {user(d.user_id)}
                    </bdi>
                  )}
                </TableCell>
                {data.viewer.admin && (
                  <TableCell className="hide-sm max-w-48 truncate">
                    <bdi
                      title={accountHint(
                        data.users.find((u) => u.id === d.user_id),
                        user(d.user_id),
                      )}
                    >
                      {user(d.user_id)}
                    </bdi>
                  </TableCell>
                )}
                <TableCell>
                  <Badge
                    variant={d.revoked_at || d.paused ? "outline" : "default"}
                  >
                    {d.revoked_at !== null
                      ? "已撤销"
                      : d.paused
                        ? "已暂停"
                        : "已授权"}
                  </Badge>
                  <div className="text-muted-foreground mt-1 text-xs sm:hidden">
                    <div>
                      同步 {d.last_sync_at ? date(d.last_sync_at) : "—"}
                    </div>
                    <div>
                      代理 {d.last_proxy_at ? date(d.last_proxy_at) : "—"}
                    </div>
                  </div>
                </TableCell>
                <TableCell className="hide-sm">
                  {d.last_sync_at ? date(d.last_sync_at) : "—"}
                </TableCell>
                <TableCell className="hide-sm">
                  {d.last_proxy_at ? date(d.last_proxy_at) : "—"}
                </TableCell>
                <TableCell>
                  {d.revoked_at === null ? (
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => {
                        write.reset();
                        setSelected(d);
                      }}
                    >
                      撤销
                    </Button>
                  ) : (
                    "—"
                  )}
                </TableCell>
              </>
            )}
          />
        </CardContent>
      </Card>
      {showPair && <Pair initialCode={urlCode} close={closePair} />}
      {selected && (
        <Confirm
          title="撤销设备"
          description={`撤销「${selected.name}」的同步凭据。若要恢复使用，需重新配对。`}
          close={() => setSelected(undefined)}
          action="确认撤销"
          confirm={() =>
            write.mutate({ path: "devices/" + selected.id + "/revoke" })
          }
          pending={write.isPending}
          failure={write.error}
        />
      )}
    </>
  );
}
