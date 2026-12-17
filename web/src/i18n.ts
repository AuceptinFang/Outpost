import { createContext, useContext } from "react";

export const languages = [
  { value: "zh", nativeLabel: "中文" },
  { value: "en", nativeLabel: "English" },
  { value: "ja", nativeLabel: "日本語" },
] as const;
export type Language = (typeof languages)[number]["value"];
export const LanguageContext = createContext<Language>("zh");
const labels = {
  workspace: ["工作区", "Workspace", "ワークスペース"],
  admin: ["管理", "Administration", "管理"],
  overview: ["总览", "Overview", "概要"],
  applications: ["报备单", "Reports", "申告一覧"],
  people: ["用户与设备", "Users & devices", "ユーザーと端末"],
  events: ["操作记录", "Activity", "操作履歴"],
  settings: ["设置", "Settings", "設定"],
  operator: ["本机管理员", "Local operator", "ローカル管理者"],
  local: [
    "仅本机 · 网关未连接",
    "Local only · Gateway offline",
    "ローカルのみ · 未接続",
  ],
  language: ["语言", "Language", "言語"],
  light: ["切换到浅色", "Switch to light", "ライトモード"],
  dark: ["切换到深色", "Switch to dark", "ダークモード"],
  refresh: ["刷新", "Refresh", "更新"],
  auto: ["自动刷新", "Auto refresh", "自動更新"],
  new: ["新建报备", "New report", "新規申告"],
  submit: ["提交报备", "Submit report", "申告を送信"],
  cancel: ["取消", "Cancel", "キャンセル"],
  confirm: ["确认", "Confirm", "確認"],
  saved: ["已保存", "Saved", "保存しました"],
  reset: ["还原更改", "Discard changes", "変更を破棄"],
  save: ["保存设置", "Save settings", "設定を保存"],
  activity: ["报备趋势", "Report activity", "申告の推移"],
  recent: ["最近报备", "Recent reports", "最近の申告"],
  all: ["全部", "All", "すべて"],
  total: ["累计报备", "Total reports", "申告総数"],
  current: ["有效报备", "Active reports", "有効な申告"],
  targets: ["目标网段", "Target networks", "対象ネットワーク"],
  targetHint: [
    "填写 IPv4 CIDR，多个网段用英文逗号分隔。",
    "Enter IPv4 CIDRs separated by commas.",
    "IPv4 CIDR をカンマで区切って入力してください。",
  ],
  reason: ["报备理由", "Reason", "申告理由"],
  reasonHint: [
    "说明访问用途与授权范围",
    "Describe the purpose and authorization",
    "用途と許可範囲を入力",
  ],
  duration: ["有效时长", "Duration", "有効期間"],
  hour: ["小时", "h", "時間"],
  minute: ["分钟", "min", "分"],
  submittedAt: ["提交时间", "Submitted", "申告日時"],
  expires: ["到期时间", "Expires", "有効期限"],
  revokedAt: ["撤销时间", "Revoked", "取り消し日時"],
  consent: [
    "我已了解流量将被审计，承诺不开展未经授权的渗透活动。",
    "I understand that traffic will be audited and agree not to conduct unauthorized penetration testing.",
    "通信が監査されることを理解し、無許可の侵入テストを行いません。",
  ],
  localNote: [
    "报备仅保存在本机，不会下发路由或开通网络访问。",
    "Saved locally. No routes or network access will be granted.",
    "ローカルに保存されます。経路やアクセス権は変更されません。",
  ],
  empty: ["暂无报备单", "No reports yet", "申告はありません"],
  viewAll: ["查看全部", "View all", "すべて表示"],
  search: [
    "搜索网段、理由或用户",
    "Search networks, reasons or users",
    "ネットワーク・理由・ユーザーを検索",
  ],
  filter: ["筛选状态", "Filter status", "状態で絞り込み"],
  noResults: [
    "没有符合条件的记录",
    "No matching records",
    "該当する記録がありません",
  ],
  clear: ["清空筛选", "Clear filters", "絞り込みを解除"],
  details: ["报备详情", "Report details", "申告の詳細"],
  status: ["状态", "Status", "状態"],
  valid: ["有效", "Active", "有効"],
  expired: ["已过期", "Expired", "期限切れ"],
  revoked: ["已撤销", "Revoked", "取り消し済み"],
  revoke: ["撤销报备", "Revoke report", "申告を取り消す"],
  revokeHint: [
    "撤销后此报备立即失效，历史记录保留。",
    "This report will expire immediately. Its history is retained.",
    "直ちに無効になります。履歴は保持されます。",
  ],
  version: ["协议版本", "Agreement version", "同意書の版"],
  user: ["用户", "User", "ユーザー"],
  users: ["用户总数", "Users", "ユーザー数"],
  device: ["设备", "Device", "端末"],
  devices: ["已登记设备", "Registered devices", "登録端末"],
  registeredAt: ["登记时间", "Registered", "登録日時"],
  disabled: ["已禁用", "Disabled", "無効"],
  enabled: ["已启用", "Enabled", "有効"],
  disable: ["禁用账号", "Disable account", "アカウントを無効化"],
  enable: ["启用账号", "Enable account", "アカウントを有効化"],
  localChange: [
    "只更新本机账号记录。当前未连接网关，不会中断网络会话。",
    "Only local records will change. No gateway is connected and no network session will be interrupted.",
    "ローカル記録のみ更新します。ゲートウェイに未接続のため、通信は切断されません。",
  ],
  noPeople: ["尚无登记记录", "No registrations", "登録情報はありません"],
  eventTime: ["时间", "Time", "日時"],
  action: ["操作", "Action", "操作"],
  object: ["对象", "Object", "対象"],
  submitted: ["提交报备", "Report submitted", "申告を送信"],
  updated: ["修改设置", "Settings updated", "設定を変更"],
  logHint: [
    "最近 200 条本机操作。网络流量审计尚未接入。",
    "Last 200 local actions. Traffic auditing is not connected.",
    "直近のローカル操作 200 件。通信監査は未接続です。",
  ],
  emptyLog: ["暂无操作记录", "No activity yet", "操作履歴はありません"],
  policy: ["报备规则", "Report policy", "申告ルール"],
  maxHours: ["单次最长时长", "Maximum duration", "最大有効期間"],
  defaultHours: ["默认有效时长", "Default duration", "既定の有効期間"],
  audit: ["审计", "Audit", "監査"],
  window: ["聚合窗口", "Aggregation window", "集計間隔"],
  windowHint: [
    "仅保存窗口长度。网关和日志投递尚未接入。",
    "Stores the window length only. Gateway and log delivery are offline.",
    "集計間隔のみ保存。ゲートウェイとログ送信は未接続です。",
  ],
  limitHint: [
    "仅影响新报备。最长 24 小时。",
    "Applies to new reports only. Maximum 24 hours.",
    "新規申告に適用。上限は 24 時間です。",
  ],
  allowed: ["允许的网段", "Allowed targets", "許可範囲"],
  cidrRule: [
    "非私网 IPv4 · /24 至 /32",
    "Non-private IPv4 · /24 to /32",
    "非プライベート IPv4 · /24 ～ /32",
  ],
  invalidSettings: [
    "默认时长不得超过最长时长，审计窗口应为 1 至 1440 分钟。",
    "Default duration must fit the maximum. Use 1–1440 minutes for audit.",
    "既定の有効期間は上限以内、集計間隔は 1～1440 分で指定してください。",
  ],
  invalidHours: [
    "请检查报备时长是否符合当前设置。",
    "Check the duration against the current limit.",
    "有効期間の上限を確認してください。",
  ],
  invalidReason: [
    "请填写 1 至 500 字的理由。",
    "Enter a reason of 1–500 characters.",
    "理由を 1～500 文字で入力してください。",
  ],
  invalidCidr: [
    "请使用非私网 IPv4 的网络起始地址，前缀为 /24 至 /32。",
    "Use non-private IPv4 network addresses, /24 to /32.",
    "非プライベート IPv4 のネットワークアドレスと /24～/32 を指定してください。",
  ],
  agreementRequired: [
    "请先阅读并同意使用协议。",
    "Accept the agreement to continue.",
    "同意が必要です。",
  ],
  stale: [
    "记录已发生变化，请刷新后重试。",
    "Data changed. Refresh and try again.",
    "更新してから再試行してください。",
  ],
  unavailable: [
    "无法完成操作，请检查本机服务后重试。",
    "Check the local service and retry.",
    "ローカルサービスを確認して再試行してください。",
  ],
  saving: ["保存中…", "Saving…", "保存中…"],
  prev: ["上一页", "Previous", "前へ"],
  next: ["下一页", "Next", "次へ"],
  days: ["天", "days", "日"],
  system: ["服务状态", "Services", "サービス"],
  disconnected: ["未接入", "Not connected", "未接続"],
  connected: ["已连接", "Connected", "接続済み"],
  gateway: ["网关", "Gateway", "ゲートウェイ"],
} as const;
export type Label = keyof typeof labels;
export function useText() {
  const lang = useContext(LanguageContext);
  const n = languages.findIndex((l) => l.value === lang);
  const t = (key: Label) => labels[key][n];
  const date = (seconds: number) =>
    new Date(seconds * 1000).toLocaleString(lang, {
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      hour12: false,
    });
  return {
    lang,
    t,
    date,
    error: (e: unknown) =>
      t(
        e instanceof Error && Object.hasOwn(labels, e.message)
          ? (e.message as Label)
          : "unavailable",
      ),
  };
}
