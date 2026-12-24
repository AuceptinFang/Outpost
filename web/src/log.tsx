import { Card, CardContent, TableCell } from "@lexmount.com/abyss-ui";
import { type Event, type Snapshot, date } from "./api";
import { Records, accountHint, useUser } from "./shared";

const actions: Record<Event["action"], string> = {
  device_added: "绑定设备",
  device_logout: "设备退出",
  device_revoked: "撤销设备",
  settings: "修改设置",
  submitted: "新增规则",
  revoked: "撤销规则",
  disabled: "禁用账号",
  enabled: "启用账号",
};

export function Log({ data }: { data: Snapshot }) {
  const user = useUser(data);
  const accounts = new Map(data.users.map((u) => [u.id, u]));
  const actors = !data.viewer.local;
  const object = (e: Event) =>
    e.action.startsWith("device_")
      ? "设备 #" + e.object_id
      : e.action === "disabled" || e.action === "enabled"
        ? user(e.object_id)
        : e.action === "settings"
          ? "设置 · 第 " + e.object_id + " 版"
          : "规则 #" + e.object_id;
  return (
    <>
      <Card className="min-w-0">
        <CardContent>
          <Records
            items={data.events}
            head={[
              { label: "时间" },
              ...(actors ? [{ label: "操作人", className: "hide-sm" }] : []),
              { label: "操作" },
              { label: "对象" },
            ]}
            empty="暂无操作记录"
            row={(e) => (
              <>
                <TableCell>{date(e.occurred_at)}</TableCell>
                {actors && (
                  <TableCell className="hide-sm max-w-48 truncate">
                    <bdi
                      title={accountHint(
                        accounts.get(e.actor_id),
                        user(e.actor_id),
                      )}
                    >
                      {user(e.actor_id)}
                    </bdi>
                  </TableCell>
                )}
                <TableCell>{actions[e.action]}</TableCell>
                <TableCell className="max-w-56 truncate">
                  <bdi>{object(e)}</bdi>
                </TableCell>
              </>
            )}
          />
        </CardContent>
      </Card>
    </>
  );
}
