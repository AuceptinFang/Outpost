import { useState } from "react";
import { type Settings, type Snapshot, useWrite } from "./api";
import { Failure, PageHead } from "./shared";

type Hours = "max_hours" | "default_hours";

export function Preferences({ data }: { data: Snapshot }) {
  const [draft, setDraft] = useState<Settings>();
  const current = draft ?? data.settings;
  const stale =
    draft !== undefined && draft.revision !== data.settings.revision;
  const write = useWrite(() => setDraft(undefined));
  const field = (key: Hours, label: string, hint: string, max: number) => (
    <div className="setting">
      <div>
        <label htmlFor={key}>{label}</label>
        <p className="hint" id={key + "-hint"}>
          {hint}
        </p>
      </div>
      <span className="suffixed">
        <input
          id={key}
          aria-describedby={key + "-hint"}
          className="input"
          value={current[key] || ""}
          required
          type="number"
          min={1}
          max={max}
          disabled={write.isPending}
          onChange={(e) => {
            write.reset();
            setDraft({ ...current, [key]: Number(e.target.value) });
          }}
        />
        小时
      </span>
    </div>
  );
  return (
    <section className="page narrow">
      <PageHead
        title="设置"
        note="只影响之后提交的报备，已有报备保持原到期时间。"
      />
      <form
        className="sheet"
        onSubmit={(e) => {
          e.preventDefault();
          write.mutate({ path: "settings", method: "PUT", body: current });
        }}
      >
        {field("max_hours", "单次最长时长", "上限 24 小时", 24)}
        {field(
          "default_hours",
          "默认有效时长",
          "新建报备时预填，不超过单次最长时长",
          current.max_hours,
        )}
        <div className="setting">
          <div>
            <span>允许的网段</span>
            <p className="hint">由服务端校验，暂不可修改</p>
          </div>
          <span className="muted">非私网 IPv4 · /24 至 /32</span>
        </div>
        <footer>
          {stale ? (
            <p className="notice" role="alert">
              设置已在别处修改。
              <button
                type="button"
                className="text-button"
                onClick={() => setDraft(undefined)}
              >
                载入最新设置
              </button>
            </p>
          ) : (
            <Failure error={write.error} />
          )}
          {write.isSuccess && !draft && (
            <span className="saved" role="status">
              已保存
            </span>
          )}
          <button
            className="btn primary"
            disabled={!draft || stale || write.isPending}
            type="submit"
          >
            {write.isPending ? "保存中…" : "保存设置"}
          </button>
        </footer>
      </form>
    </section>
  );
}
