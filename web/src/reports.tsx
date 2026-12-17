import { useState } from "react";
import { useSearchParams } from "react-router";
import { Plus, Search } from "lucide-react";
import {
  type Report,
  type Snapshot,
  type State,
  date,
  remaining,
  states,
  status,
  useWrite,
} from "./api";
import { Confirm, Failure, Modal, PageHead, Records } from "./shared";

const LOCAL_NOTE = "报备仅保存在本机，不会下发路由或开通网络访问。";
const CIDR_RULE = "非私网 IPv4 · /24 至 /32";
const filters = ["all", "valid", "expired", "revoked"] as const;
type Filter = (typeof filters)[number];

export function Reports({ data }: { data: Snapshot }) {
  const [params, setParams] = useSearchParams();
  const [search, setSearch] = useState("");
  const [detail, setDetail] = useState<number>();
  const [creating, setCreating] = useState(false);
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
      (!q || [...r.targets, r.reason].some((s) => s.toLowerCase().includes(q))),
  );
  const selected = data.applications.find((r) => r.id === detail);
  return (
    <section className="page">
      <PageHead
        title="报备单"
        note={`${count("valid")} 条生效中 · 单次最长 ${data.settings.max_hours} 小时 · ${CIDR_RULE}`}
      >
        <button className="btn primary" onClick={() => setCreating(true)}>
          <Plus aria-hidden />
          新建报备
        </button>
      </PageHead>
      {data.applications.length > 0 && (
        <div className="toolbar">
          <div className="segments" role="group" aria-label="按状态筛选">
            {filters.map((f) => (
              <button
                key={f}
                aria-pressed={filter === f}
                onClick={() => setParams(f === "all" ? {} : { status: f })}
              >
                {f === "all" ? "全部" : states[f]}
                <span className="count">{count(f)}</span>
              </button>
            ))}
          </div>
          <label className="search">
            <Search aria-hidden />
            <input
              type="search"
              className="input"
              aria-label="搜索网段或理由"
              placeholder="搜索网段或理由"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </label>
        </div>
      )}
      <Records
        key={filter + q}
        className="reports"
        items={records}
        head={[
          { label: "目标网段" },
          { label: "理由", className: "reason" },
          { label: "到期" },
          { label: "状态" },
        ]}
        empty={
          data.applications.length ? (
            "没有符合条件的报备"
          ) : (
            <>
              <strong>暂无报备单</strong>
              {LOCAL_NOTE}
            </>
          )
        }
        row={(r) => {
          const state = status(r, data.now);
          return (
            <>
              <td>
                <button className="cidr" onClick={() => setDetail(r.id)}>
                  {r.targets[0] ?? "#" + r.id}
                  {r.targets.length > 1 && (
                    <span className="more">+{r.targets.length - 1}</span>
                  )}
                </button>
              </td>
              <td className="reason">{r.reason}</td>
              <td className="when">
                {date(r.expires_at)}
                {state === "valid" && (
                  <span className="muted">
                    剩 {remaining(r.expires_at - data.now)}
                  </span>
                )}
              </td>
              <td>
                <Status state={state} />
              </td>
            </>
          );
        }}
      />
      {selected && (
        <Details
          data={data}
          item={selected}
          close={() => setDetail(undefined)}
        />
      )}
      {creating && <NewReport data={data} close={() => setCreating(false)} />}
    </section>
  );
}

function Status({ state }: { state: State }) {
  return (
    <span className="status" data-state={state}>
      {states[state]}
    </span>
  );
}

function NewReport({ data, close }: { data: Snapshot; close: () => void }) {
  const write = useWrite(close);
  const [accepted, setAccepted] = useState(false);
  return (
    <Modal
      title="新建报备"
      note={LOCAL_NOTE}
      close={close}
      busy={write.isPending}
    >
      <form
        className="form"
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
          <input
            name="targets"
            required
            maxLength={2500}
            placeholder="192.0.2.0/24, 198.51.100.8/32"
            className="input mono"
          />
          <span className="hint">多个网段用英文逗号分隔 · {CIDR_RULE}</span>
        </label>
        <label className="field">
          报备理由
          <textarea
            required
            name="reason"
            rows={3}
            maxLength={500}
            className="input"
            placeholder="说明访问用途与授权范围"
          />
        </label>
        <label className="field">
          有效时长
          <span className="suffixed">
            <input
              required
              type="number"
              name="hours"
              className="input"
              min="1"
              max={data.settings.max_hours}
              defaultValue={data.settings.default_hours}
            />
            小时，最长 {data.settings.max_hours} 小时
          </span>
        </label>
        <label className="consent">
          <input
            type="checkbox"
            required
            checked={accepted}
            onChange={(e) => setAccepted(e.target.checked)}
          />
          我已了解流量将被审计，承诺不开展未经授权的渗透活动。
        </label>
        <Failure error={write.error} />
        <footer>
          <button
            className="btn"
            type="button"
            onClick={close}
            disabled={write.isPending}
          >
            取消
          </button>
          <button
            className="btn primary"
            type="submit"
            disabled={!accepted || write.isPending}
          >
            {write.isPending ? "提交中…" : "提交报备"}
          </button>
        </footer>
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
  const [confirm, setConfirm] = useState(false);
  const write = useWrite(close);
  const state = status(r, data.now);
  if (confirm)
    return (
      <Confirm
        title={"撤销报备 #" + r.id}
        description="撤销后立即失效，记录会保留。"
        action="确认撤销"
        close={() => setConfirm(false)}
        pending={write.isPending}
        failure={write.error}
        confirm={() =>
          write.mutate({ path: "applications/" + r.id + "/revoke" })
        }
      />
    );
  const rows: [string, string][] = [
    ["理由", r.reason],
    ["提交时间", date(r.submitted_at)],
    ["到期时间", date(r.expires_at)],
  ];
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
      <dl className="facts">
        <dt>目标网段</dt>
        <dd className="mono">
          {r.targets.map((t) => (
            <div key={t}>{t}</div>
          ))}
        </dd>
        {rows.map(([name, value]) => (
          <div className="contents" key={name}>
            <dt>{name}</dt>
            <dd>{value}</dd>
          </div>
        ))}
      </dl>
      <footer>
        <button className="btn" onClick={close}>
          关闭
        </button>
        {state === "valid" && (
          <button className="btn danger" onClick={() => setConfirm(true)}>
            撤销报备
          </button>
        )}
      </footer>
    </Modal>
  );
}
