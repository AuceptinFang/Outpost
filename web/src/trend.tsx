import { useState } from "react";
import {
  Card,
  CardHeader,
  CardTitle,
  CardAction,
  CardContent,
  ToggleGroup,
  ToggleGroupItem,
} from "@lexmount.com/abyss-ui";
import { useText } from "./i18n";
import { type Snapshot } from "./api";
import {
  AreaChart,
  Area,
  Tooltip,
  CartesianGrid,
  XAxis,
  YAxis,
  ResponsiveContainer,
} from "recharts";

export default function Trend({ data }: { data: Snapshot }) {
  const { t, lang } = useText();
  const [days, setDays] = useState(7);
  const dateKey = (d: Date) =>
    d.toLocaleDateString(lang, { month: "short", day: "numeric" });
  const counts = new Map<string, number>();
  const start = new Date(data.now * 1000);
  start.setHours(0, 0, 0, 0);
  start.setDate(start.getDate() - days + 1);
  for (const r of data.applications) {
    if (r.submitted_at * 1000 < start.getTime()) continue;
    const key = dateKey(new Date(r.submitted_at * 1000));
    counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  const chart = Array.from({ length: days }, (_, i) => {
    const d = new Date(start);
    d.setDate(d.getDate() + i);
    const day = dateKey(d);
    return { day, count: counts.get(day) ?? 0 };
  });
  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("activity")}</CardTitle>
        <CardAction>
          <ToggleGroup
            type="single"
            size="sm"
            variant="outline"
            value={String(days)}
            onValueChange={(v) => {
              if (v) setDays(Number(v));
            }}
          >
            {[7, 30].map((n) => (
              <ToggleGroupItem key={n} value={String(n)}>
                {n} {t("days")}
              </ToggleGroupItem>
            ))}
          </ToggleGroup>
        </CardAction>
      </CardHeader>
      <CardContent className="h-52 overflow-clip text-xs">
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart
            data={chart}
            margin={{ top: 6, right: 18, bottom: 0, left: 0 }}
          >
            <defs>
              <linearGradient id="wash" x1="0" x2="0" y1="0" y2="1">
                <stop
                  offset="0%"
                  stopColor="var(--chart-1)"
                  stopOpacity=".32"
                />
                <stop
                  offset="100%"
                  stopColor="var(--chart-1)"
                  stopOpacity=".02"
                />
              </linearGradient>
            </defs>
            <CartesianGrid vertical={false} stroke="var(--border)" />
            <XAxis
              dataKey="day"
              tickMargin={8}
              minTickGap={20}
              tickLine={false}
              axisLine={false}
              stroke="var(--muted-foreground)"
            />
            <YAxis
              width={30}
              allowDecimals={false}
              tickLine={false}
              axisLine={false}
              stroke="var(--muted-foreground)"
            />
            <Tooltip
              contentStyle={{
                background: "var(--popover)",
                borderColor: "var(--border)",
                borderRadius: 8,
              }}
            />
            <Area
              name={t("applications")}
              dataKey="count"
              type="linear"
              isAnimationActive={false}
              stroke="var(--chart-1)"
              strokeWidth={2}
              fill="url(#wash)"
            />
          </AreaChart>
        </ResponsiveContainer>
      </CardContent>
    </Card>
  );
}
