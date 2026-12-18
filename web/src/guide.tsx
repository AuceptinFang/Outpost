import type { ReactNode } from "react";
import { Link } from "react-router";
import type { Snapshot } from "./api";
import { InstallClient } from "./install";
import { CopyPrompt } from "./agent";

function Code({ children }: { children: ReactNode }) {
  return (
    <code className="bg-muted rounded px-1.5 py-0.5 font-mono text-[13px] [overflow-wrap:anywhere]">
      {children}
    </code>
  );
}

function Step({
  n,
  title,
  children,
}: {
  n: number;
  title: string;
  children: ReactNode;
}) {
  return (
    <li className="grid grid-cols-[1.75rem_minmax(0,1fr)] gap-x-3">
      <span className="bg-muted text-muted-foreground flex size-7 items-center justify-center rounded-full text-sm font-medium tabular-nums">
        {n}
      </span>
      <div className="grid min-w-0 gap-2 pt-0.5 text-sm leading-relaxed">
        <h3 className="text-base leading-6 font-semibold">{title}</h3>
        {children}
      </div>
    </li>
  );
}

const commands: [string, string][] = [
  ["outpost-client status", "查看登录、同步和隧道状态"],
  ["outpost-client sync", "立即同步路由规则"],
  ["outpost-client down", "暂停本机，up 恢复"],
  ["sudo outpost-client update", "升级到最新发行版"],
  ["outpost-client logout", "解绑本机，换账号或卸载前运行"],
];

export function Guide({ data }: { data: Snapshot }) {
  const { viewer, settings } = data;
  const steps: { title: string; body: ReactNode }[] = [];
  if (!viewer.local)
    steps.push({
      title: "安装客户端",
      body: settings.enrollment_open ? (
        <>
          <p>
            在要接入的电脑上运行。装好后会打开浏览器登录；在 SSH
            上安装时，打开终端给出的链接，点「确认绑定」。
          </p>
          <InstallClient />
        </>
      ) : (
        <p>管理员已暂停新设备注册。</p>
      ),
    });
  steps.push({
    title: "新增路由规则",
    body: (
      <p>
        在
        <Link className="text-primary hover:underline" to="/">
          「路由规则」
        </Link>
        填目标、用途和时长。目标可以是公网 IPv4、/24 至 /32 网段或域名，最长{" "}
        {settings.max_hours} 小时。
      </p>
    ),
  });
  if (!viewer.local)
    steps.push({
      title: "确认连通",
      body: (
        <p>
          运行 <Code>outpost-client status</Code>，显示「透明隧道
          已连接」后，就能访问规则里的目标。
        </p>
      ),
    });

  return (
    <div className="grid min-w-0 gap-10">
      <section className="grid min-w-0 gap-4">
        <h2 className="text-lg font-semibold">快速开始</h2>
        <ol className="grid min-w-0 gap-6">
          {steps.map((s, i) => (
            <Step key={s.title} n={i + 1} title={s.title}>
              {s.body}
            </Step>
          ))}
        </ol>
      </section>
      {!viewer.local && (
        <section className="grid min-w-0 gap-3 text-sm">
          <h2 className="text-lg font-semibold">常用命令</h2>
          <dl className="grid grid-cols-1 gap-x-6 gap-y-2 sm:grid-cols-[auto_minmax(0,1fr)]">
            {commands.map(([cmd, what]) => (
              <div className="contents" key={cmd}>
                <dt className="font-mono text-[13px]">{cmd}</dt>
                <dd className="text-muted-foreground mb-2 sm:mb-0">{what}</dd>
              </div>
            ))}
          </dl>
        </section>
      )}
      <section className="grid min-w-0 justify-items-start gap-3 text-sm leading-relaxed">
        <h2 className="text-lg font-semibold">交给 AI</h2>
        {viewer.local ? (
          <p>
            把提示词粘贴给 Claude Code、Codex 等 agent。它会读
            <a className="text-primary hover:underline" href="/agent.md">
              给 agent 的说明
            </a>
            ，在本机查看或撤销规则。新增时由你打开预填链接、勾选协议并保存。
            {viewer.admin && "部署或升级服务端前会先问你。"}
          </p>
        ) : (
          <>
            <p>
              把提示词粘贴给 Claude Code、Codex 等
              agent。提示词里带一个只属于你的口令，8 小时内有效，agent
              凭它可以：
            </p>
            <ul className="list-disc space-y-1 pl-5">
              <li>查看你的路由规则和设备</li>
              <li>生成预填链接，由你在网页核对规则、勾选协议并保存</li>
              <li>撤销你的路由规则，撤销前先问你</li>
              {viewer.admin && (
                <>
                  <li>部署和升级服务端，在服务器上运行命令前先问你</li>
                  <li>修改「设置」，比如填出口地址和公钥</li>
                </>
              )}
            </ul>
            <p>
              它不能{viewer.admin ? "" : "改设置、"}
              管理用户或绑定设备。口令可以在右上角的账号里随时作废。完整规则见
              <a className="text-primary hover:underline" href="/agent.md">
                给 agent 的说明
              </a>
              。
            </p>
          </>
        )}
        <CopyPrompt local={viewer.local} admin={viewer.admin} />
      </section>
    </div>
  );
}
