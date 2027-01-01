import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import type { ActivityPoint } from "@/lib/agentshield/types";

const series = [
  { key: "allow", name: "Allow", color: "var(--allow)" },
  { key: "block", name: "Block", color: "var(--block)" },
  { key: "review", name: "Review", color: "var(--review)" },
] as const;

export function ActivityChart({ data }: { data: ActivityPoint[] }) {
  if (data.length === 0 || data.every((point) => point.allow + point.block + point.review === 0)) {
    return (
      <p className="py-16 text-center text-sm text-muted-foreground">
        No decision activity in this period.
      </p>
    );
  }
  return (
    <>
      <div
        className="h-64 min-w-0 w-full"
        role="img"
        aria-label={`Decision activity over time across ${data.length} time buckets`}
      >
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={data} margin={{ left: -20, right: 8, top: 8 }}>
            <defs>
              {series.map((s) => (
                <linearGradient key={s.key} id={`fill-${s.key}`} x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor={s.color} stopOpacity={0.35} />
                  <stop offset="100%" stopColor={s.color} stopOpacity={0} />
                </linearGradient>
              ))}
            </defs>
            <CartesianGrid stroke="var(--border)" vertical={false} />
            <XAxis
              dataKey="label"
              stroke="var(--muted-foreground)"
              fontSize={11}
              tickLine={false}
              axisLine={false}
            />
            <YAxis
              stroke="var(--muted-foreground)"
              fontSize={11}
              tickLine={false}
              axisLine={false}
            />
            <Tooltip
              contentStyle={{
                background: "var(--popover)",
                border: "1px solid var(--border)",
                borderRadius: 12,
                fontSize: 12,
              }}
            />
            {series.map((s) => (
              <Area
                key={s.key}
                isAnimationActive={false}
                type="monotone"
                dataKey={s.key}
                name={s.name}
                stroke={s.color}
                strokeWidth={2}
                fill={`url(#fill-${s.key})`}
              />
            ))}
          </AreaChart>
        </ResponsiveContainer>
      </div>
      <ul className="mt-3 flex gap-4 text-xs text-muted-foreground">
        {series.map((s) => (
          <li key={s.key} className="flex items-center gap-1.5">
            <span className="size-2 rounded-full" style={{ background: s.color }} />
            {s.name}
          </li>
        ))}
      </ul>
    </>
  );
}
