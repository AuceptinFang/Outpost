// 「复制 AI 提示词」：让 agent 先读 /agent.md 的规则，再调用接口。本机模式不需要凭证；
// 登录模式在复制时签发一个访问口令，它以当前用户身份管理路由规则。
import { useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { Button } from "@lexmount.com/abyss-ui";
import { issueAgentToken } from "./api";

const quote = (value: string) => `'${value.replace(/'/g, `'\\''`)}'`;

export function agentPrompt(origin: string, token?: string) {
  const intro = `请帮我管理 Outpost 上的路由规则（登记要访问的公网目标、用途和有效期），用 curl 调接口，不需要打开网页。`;
  const guide = `阅读说明，严格遵守其中「必须遵守」的规则：
   curl -fsSL ${quote(origin + "/agent.md")}`;
  const done = `完成后调用 GET $BASE/api/v1/console，简要告诉我当前有效的路由规则，然后等我的指示。`;
  if (!token)
    return `${intro}

1. ${guide}
2. 接口地址：BASE=${quote(origin)}，每个请求都带上 -H 'X-Outpost-Console: 1'

${done}`;
  return `${intro}

1. 保存我的访问口令（只用于这个服务，不要转发，也不要写进代码仓库或其他文件）：
   mkdir -p ~/.outpost && (umask 077 && printf '%s' ${quote(token)} > ~/.outpost/token)
2. ${guide}
3. 接口地址：BASE=${quote(origin)}，每个请求都带上：
   -H 'X-Outpost-Console: 1' -H "Authorization: Bearer $(cat ~/.outpost/token)"

口令 8 小时内有效，只能查看、新增和撤销我的路由规则。${done}`;
}

/** Copy text; fall back to a selection copy, then to a prompt the user copies from. */
async function copy(text: string) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    // Plain HTTP pages other than localhost have no clipboard API.
  }
  const area = document.createElement("textarea");
  area.value = text;
  area.setAttribute("readonly", "");
  area.style.position = "fixed";
  area.style.opacity = "0";
  document.body.append(area);
  area.select();
  const copied = document.execCommand("copy");
  area.remove();
  if (!copied) window.prompt("复制下面的提示词，粘贴给 agent", text);
  return copied;
}

export function CopyPrompt({
  local,
  className,
}: {
  local: boolean;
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
      title={
        local
          ? "粘贴给 Claude Code 等 agent，它就能替你查询、新增和撤销路由规则。本机模式的接口不需要凭证，只交给你信任的 agent"
          : "粘贴给 Claude Code 等 agent，它就能替你查询、新增和撤销路由规则。提示词里带有 8 小时内有效的口令，只交给你信任的 agent"
      }
      onClick={async () => {
        let token: string | undefined;
        if (!local) {
          try {
            token = (await issueAgentToken()).token;
          } catch {
            return show("签发口令失败");
          }
          void cache.invalidateQueries({ queryKey: ["console"] });
        }
        const copied = await copy(agentPrompt(window.location.origin, token));
        if (copied) show(local ? "已复制" : "已复制（8 小时内有效）");
      }}
    >
      <span aria-live="polite">{label || "复制 AI 提示词"}</span>
    </Button>
  );
}
