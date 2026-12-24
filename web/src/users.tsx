import { useState } from "react";
import {
  Badge,
  Button,
  Card,
  CardContent,
  TableCell,
} from "@lexmount.com/abyss-ui";
import { type Account, type Snapshot, useWrite } from "./api";
import { Confirm, Records, useUser } from "./shared";

export function Users({ data }: { data: Snapshot }) {
  const user = useUser(data);
  const [pending, setPending] = useState<Account>();
  const close = () => setPending(undefined);
  const write = useWrite(close);
  const disabling = pending?.disabled_at == null;
  return (
    <>
      <Card className="min-w-0">
        <CardContent>
          <Records
            items={data.users.filter((account) => !account.local)}
            head={[{ label: "账号" }, { label: "状态" }, { label: "操作" }]}
            empty="暂无用户"
            row={(u) => (
              <>
                <TableCell className="max-w-80">
                  <bdi
                    className="block truncate font-medium"
                    title={user(u.id)}
                  >
                    {user(u.id)}
                  </bdi>
                  {u.username && (
                    <bdi
                      className="text-muted-foreground block truncate font-mono text-xs"
                      title={u.subject}
                    >
                      {u.subject}
                    </bdi>
                  )}
                </TableCell>
                <TableCell>
                  <Badge
                    variant={u.disabled_at === null ? "secondary" : "outline"}
                  >
                    {u.disabled_at === null ? "正常" : "已禁用"}
                  </Badge>
                </TableCell>
                <TableCell>
                  {u.id === data.viewer.id ? (
                    <span className="text-muted-foreground">当前账号</span>
                  ) : (
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => {
                        write.reset();
                        setPending(u);
                      }}
                    >
                      {u.disabled_at === null ? "禁用" : "启用"}
                    </Button>
                  )}
                </TableCell>
              </>
            )}
          />
        </CardContent>
        {pending && (
          <Confirm
            title={(disabling ? "禁用" : "启用") + "账号 · " + user(pending.id)}
            description={disabling ? "将注销其会话并撤销所有设备。" : undefined}
            action={disabling ? "确认禁用" : "确认启用"}
            close={close}
            pending={write.isPending}
            failure={write.error}
            confirm={() =>
              write.mutate({
                path: "users/" + pending.id + "/status",
                method: "PUT",
                body: { disabled: pending.disabled_at === null },
              })
            }
          />
        )}
      </Card>
    </>
  );
}
