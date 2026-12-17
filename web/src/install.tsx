import { useState } from "react";
import { Button } from "@lexmount.com/abyss-ui";
import { Check, Copy, Download, Terminal } from "lucide-react";

const release = "https://github.com/AuceptinFang/Outpost/releases/latest";

export function InstallClient() {
  const [windows, setWindows] = useState(() =>
    /Windows/.test(navigator.userAgent),
  );
  const [feedback, setFeedback] = useState("");
  const { protocol, hostname, origin } = window.location;
  const secure =
    protocol === "https:" || ["localhost", "127.0.0.1"].includes(hostname);
  const path = windows ? "/install.ps1" : "/install.sh";
  const command = windows
    ? `& ([scriptblock]::Create((Invoke-RestMethod '${origin}${path}'))) -Server '${origin}'`
    : `curl -fsSL '${origin}${path}' | sh -s -- '${origin}'`;

  async function copy() {
    try {
      await navigator.clipboard.writeText(command);
      setFeedback("已复制");
    } catch {
      setFeedback("请手动复制下方命令");
    }
    window.setTimeout(() => setFeedback(""), 2400);
  }

  return (
    <section className="grid min-w-0 gap-3 rounded-xl border bg-card p-4 text-sm sm:p-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="flex items-center gap-2 text-base font-semibold">
          <Terminal size={18} aria-hidden />
          安装客户端
        </h2>
        <div
          className="flex rounded-lg bg-muted p-1"
          role="group"
          aria-label="安装平台"
        >
          {["Linux / macOS", "Windows"].map((label, i) => (
            <button
              type="button"
              key={label}
              aria-pressed={windows === (i === 1)}
              className="cursor-pointer rounded-md px-3 py-1 text-xs font-medium text-muted-foreground aria-pressed:bg-background aria-pressed:text-foreground aria-pressed:shadow-sm"
              onClick={() => {
                setWindows(i === 1);
                setFeedback("");
              }}
            >
              {label}
            </button>
          ))}
        </div>
      </div>
      {secure ? (
        <>
          <p className="text-muted-foreground">
            {windows
              ? "在目标电脑上以管理员身份打开 PowerShell，粘贴运行。"
              : "在目标电脑的终端粘贴运行，按提示输入 sudo 密码。"}
            安装完成后会自动发起登录，没有浏览器时请打开终端给出的配对链接。
          </p>
          <div className="flex min-w-0 flex-wrap items-center gap-2 rounded-lg bg-muted p-3">
            <code className="min-w-0 flex-1 basis-56 font-mono text-[13px] leading-5 break-all select-all">
              {command}
            </code>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={copy}
              className="ml-auto"
            >
              {feedback === "已复制" ? <Check size={14} /> : <Copy size={14} />}
              <span aria-live="polite">{feedback || "复制安装命令"}</span>
            </Button>
          </div>
        </>
      ) : (
        <p className="text-muted-foreground">
          请通过 HTTPS 打开控制台后再复制安装命令。
        </p>
      )}
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-xs text-muted-foreground">
        <span>
          {windows
            ? "Windows x64 · 自动安装 Wintun"
            : "x86_64 / ARM64 · Linux 需 systemd"}
        </span>
        <a
          className="ml-auto inline-flex items-center gap-1 text-primary hover:underline"
          href={release}
          target="_blank"
          rel="noreferrer"
        >
          <Download size={14} />
          下载发行包
        </a>
        {secure && (
          <a
            className="text-primary hover:underline"
            href={path}
            target="_blank"
            rel="noreferrer"
          >
            查看脚本
          </a>
        )}
      </div>
    </section>
  );
}
