import { type Event, type Snapshot, date } from "./api";
import { PageHead, Records, useUser } from "./shared";

const actions: Record<Event["action"], string> = {
  settings: "修改设置",
  submitted: "提交报备",
  revoked: "撤销报备",
  disabled: "禁用账号",
  enabled: "启用账号",
};

export function Log({ data }: { data: Snapshot }) {
  const user = useUser(data);
  const object = (e: Event) =>
    e.action === "disabled" || e.action === "enabled"
      ? user(e.object_id)
      : e.action === "settings"
        ? "设置 · 第 " + e.object_id + " 版"
        : "报备单 #" + e.object_id;
  return (
    <section className="page">
      <PageHead
        title="操作记录"
        note="最近 200 条本机操作。网络流量审计尚未接入。"
      />
      <Records
        items={data.events}
        head={[{ label: "时间" }, { label: "操作" }, { label: "对象" }]}
        empty="暂无操作记录"
        row={(e) => (
          <>
            <td className="when">{date(e.occurred_at)}</td>
            <td>{actions[e.action]}</td>
            <td>{object(e)}</td>
          </>
        )}
      />
    </section>
  );
}
