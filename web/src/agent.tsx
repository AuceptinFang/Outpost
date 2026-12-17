// 「复制 AI 提示词」：让 agent 先读 /agent.md 的规则，再调用接口。本机模式不需要凭证；
// 登录模式在复制时签发一个访问口令，它以当前用户身份管理路由规则。
import { useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { Button } from "@lexmount.com/abyss-ui";
import { issueAgentToken } from "./api";

const quote = (value: string) => `'${value.replace(/'/g, `'\\''`)}'`;

export function agentPrompt(origin: string, token?: string, admin = false) {
  const intro = admin
    ? `请帮我管理 Outpost：登记路由规则（要访问的公网目标、用途和有效期），以及部署、升级服务端（控制台和出口服务）。用 curl 调接口，不需要打开网页。`
    : `请帮我管理 Outpost 上的路由规则（登记要访问的公网目标、用途和有效期），用 curl 调接口，不需要打开网页。`;
  const guide = `阅读说明，严格遵守其中「必须遵守」的规则${admin ? "，部署和升级按「部署与升级」一节做" : ""}：
   curl -fsSL ${quote(origin + "/agent.md")}`;
  const done = `完成后调用 GET $BASE/api/v1/console，简要告诉我当前有效的路由规则，然后等我的指示。`;
  if (!token)
    return `${intro}

1. ${guide}
2. 接口地址：BASE=${quote(origin)}，每个请求都带上 -H 'X-Outpost-Console: 1'

${done}`;
  const scope = admin
    ? "能查看、新增和撤销路由规则，并修改控制台设置"
    : "只能查看、新增和撤销我的路由规则";
  return `${intro}

1. 保存我的访问口令（只用于这个服务，不要转发，也不要写进代码仓库或其他文件）：
   mkdir -p ~/.outpost && (umask 077 && printf '%s' ${quote(token)} > ~/.outpost/token)
2. ${guide}
3. 接口地址：BASE=${quote(origin)}，每个请求都带上：
   -H 'X-Outpost-Console: 1' -H "Authorization: Bearer $(cat ~/.outpost/token)"

口令 8 小时内有效，${scope}。${done}`;
}

/** Copy text that may still be loading, within the click that asked for it. */
async function copy(text: Promise<string>) {
  if (typeof ClipboardItem !== "undefined" && navigator.clipboard?.write) {
    try {
      // Hand over a pending item now: Safari stops treating the write as part
      // of the click once the token request has been awaited.
      const blob = text.then((t) => new Blob([t], { type: "text/plain" }));
      await navigator.clipboard.write([
        new ClipboardItem({ "text/plain": blob }),
      ]);
      return true;
    } catch {
      await text; // A failed token request is reported as such.
    }
  }
  const value = await text;
  try {
    await navigator.clipboard.writeText(value);
    return true;
  } catch {
    // Fall back to a selection copy below.
  }
  const area = document.createElement("textarea");
  area.value = value;
  area.setAttribute("readonly", "");
  area.style.position = "fixed";
  area.style.opacity = "0";
  document.body.append(area);
  area.select();
  const copied = document.execCommand("copy");
  area.remove();
  return copied;
}

export function CopyPrompt({
  local,
  admin = false,
  className,
}: {
  local: boolean;
  admin?: boolean;
  className?: string;
}) {
  const cache = useQueryClient();
  const [label, setLabel] = useState("");
  const show = (text: string) => {
    setLabel(text);
    setTimeout(() => setLabel(""), 2500);
  };
  return (
    <Button
      variant="outline"
      size="sm"
      className={className}
      title={`粘贴给 Claude Code 等 agent，它就能替你查询、新增和撤销路由规则${
        admin ? "，部署和升级服务端" : ""
      }。${
        local ? "本机模式的接口不需要凭证" : "提示词里带有 8 小时内有效的口令"
      }，只交给你信任的 agent`}
      onClick={() => {
        const origin = window.location.origin;
        const text = local
          ? Promise.resolve(agentPrompt(origin, undefined, admin))
          : issueAgentToken().then(({ token }) => {
              void cache.invalidateQueries({ queryKey: ["console"] });
              return agentPrompt(origin, token, admin);
            });
        copy(text).then(
          (copied) =>
            show(
              copied
                ? local
                  ? "已复制"
                  : "已复制（8 小时内有效）"
                : "复制失败，请重试",
            ),
          () => show("签发口令失败"),
        );
      }}
    >
      <span aria-live="polite">{label || "复制 AI 提示词"}</span>
    </Button>
  );
}
