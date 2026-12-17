import type { ReactNode } from "react";
import type { Snapshot } from "./api";
import { InstallClient } from "./install";
import { CopyPrompt } from "./agent";

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="grid gap-2 text-sm leading-relaxed">
      <h2 className="text-base font-semibold">{title}</h2>
      {children}
    </section>
  );
}

function Code({ children }: { children: ReactNode }) {
  return (
    <code className="bg-muted rounded px-1.5 py-0.5 font-mono text-[13px]">
      {children}
    </code>
  );
}

export function Guide({ data }: { data: Snapshot }) {
  const { viewer, settings } = data;
  return (
    <div className="grid gap-8">
      {!viewer.local &&
        (settings.enrollment_open ? (
          <InstallClient />
        ) : (
          <p>管理员已暂停新设备注册。</p>
        ))}
      <Section title="新增路由规则">
        <p>
          目标填公网 IPv4 网段（/24 至 /32）、IPv4
          地址或域名，多个用英文逗号分隔，域名只保留保存时解析到的 IPv4
          地址。时长最长 {settings.max_hours}{" "}
          小时。规则有效期内，网关放行你的设备访问这些目标并记录审计；规则保存后不能修改，到期或撤销后失效。
        </p>
      </Section>
      {!viewer.local && (
        <Section title="查看连接状态">
          <p>
            用 <Code>outpost-client status</Code>{" "}
            检查系统服务和握手状态。没有有效路由规则时显示待机。保存规则后可用{" "}
            <Code>outpost-client sync</Code> 立即同步。
          </p>
          <p>
            用 <Code>outpost-client down</Code> 暂停，
            <Code>outpost-client up</Code> 恢复。更换账号或卸载前先运行{" "}
            <Code>outpost-client logout</Code>。
          </p>
        </Section>
      )}
      <Section title="交给 AI">
        <p>
          复制提示词粘贴给 Claude Code、Codex 等 agent，它会先读{" "}
          <a className="text-primary hover:underline" href="/agent.md">
            给 agent 的说明
          </a>
          。
        </p>
        <div>
          <CopyPrompt local={viewer.local} />
        </div>
      </Section>
    </div>
  );
}
