import { useState } from "react";
import { Button } from "@lexmount.com/abyss-ui";
import { Check, Copy } from "lucide-react";

const release = "https://github.com/AuceptinFang/Outpost/releases/latest";

/** The platform switch and the copyable install command for this console. */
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
      setFeedback("请手动复制");
    }
    window.setTimeout(() => setFeedback(""), 2400);
  }

  return (
    <div className="grid min-w-0 gap-2">
      <div
        className="bg-muted flex w-fit rounded-lg p-1"
        role="group"
        aria-label="安装平台"
      >
        {["Linux / macOS", "Windows"].map((label, i) => (
          <button
            type="button"
            key={label}
            aria-pressed={windows === (i === 1)}
            className="text-muted-foreground aria-pressed:bg-background aria-pressed:text-foreground cursor-pointer rounded-md px-3 py-1 text-xs font-medium aria-pressed:shadow-sm"
            onClick={() => {
              setWindows(i === 1);
              setFeedback("");
            }}
          >
            {label}
          </button>
        ))}
      </div>
      {secure ? (
        <div className="bg-muted flex min-w-0 flex-wrap items-center gap-2 rounded-lg p-3">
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
      ) : (
        <p className="text-muted-foreground">
          请通过 HTTPS 打开控制台后再复制安装命令。
        </p>
      )}
      <p className="text-muted-foreground text-xs">
        {windows
          ? "用管理员身份打开 PowerShell 运行，支持 Windows x64。"
          : "在终端运行，会提示输入 sudo 密码。支持 x86_64 / ARM64，Linux 需要 systemd。"}{" "}
        <a
          className="text-primary hover:underline"
          href={secure ? path : release}
          target="_blank"
          rel="noreferrer"
        >
          {secure ? "查看脚本" : "下载发行包"}
        </a>
      </p>
    </div>
  );
}
