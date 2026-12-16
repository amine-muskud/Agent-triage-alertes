import { severity, verdict } from "@/lib/domain";


const BARS = [
  { x: 0, height: 5 },
  { x: 3.5, height: 8.5 },
  { x: 7, height: 12 },
  { x: 10.5, height: 15.5 },
];

export function SeverityGauge({ value, size = 16 }: { value: string | null | undefined; size?: number }) {
  const meta = severity(value);
  return (
    <svg
      width={(size * 13) / 15.5}
      height={size}
      viewBox="0 0 13 15.5"
      aria-hidden="true"
      focusable="false"
      shapeRendering="crispEdges"
      className="shrink-0"
    >
      {BARS.map((bar, index) => {
        const lit = index < meta.level;
        return (
          <rect
            key={bar.x}
            x={bar.x}
            y={15.5 - bar.height}
            width={2.2}
            height={bar.height}
            fill={lit ? meta.color : "var(--border-strong)"}
            opacity={lit ? 1 : 0.6}
          />
        );
      })}
    </svg>
  );
}

export function SeverityTag({
  value,
  size = "sm",
}: {
  value: string | null | undefined;
  size?: "sm" | "md";
}) {
  const meta = severity(value);
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
      <SeverityGauge value={value} size={size === "md" ? 19 : 16} />
      <span
        className={`font-semibold tracking-wide ${size === "md" ? "text-base" : "text-xs"}`}
        style={{ color: meta.color }}
      >
        {meta.label}
      </span>
    </span>
  );
}


export function VerdictMark({ value, size = 12 }: { value: string | null | undefined; size?: number }) {
  const meta = verdict(value);
  const color = meta.color;
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 12 12"
      aria-hidden="true"
      focusable="false"
      className="shrink-0"
    >
      <circle cx="6" cy="6" r="4.6" fill={meta.shape === "solid" ? color : "none"} stroke={color} strokeWidth="1.6" />
      {meta.shape === "half" && <path d="M6 1.4A4.6 4.6 0 0 1 6 10.6Z" fill={color} />}
    </svg>
  );
}

export function VerdictTag({
  value,
  form = "short",
}: {
  value: string | null | undefined;
  form?: "short" | "long";
}) {
  const meta = verdict(value);
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
      <VerdictMark value={value} />
      <span style={{ color: meta.color }}>{form === "long" ? meta.label : meta.short}</span>
    </span>
  );
}
