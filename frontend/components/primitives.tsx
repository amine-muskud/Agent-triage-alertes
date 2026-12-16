import * as React from "react";

import { DocketSection } from "./docket";
import { IconInbox, IconRefresh, IconWarning } from "./icons";


type ButtonVariant = "solid" | "outline" | "quiet";
type ButtonSize = "sm" | "md" | "lg";

const VARIANTS: Record<ButtonVariant, string> = {
  solid:
    "bg-accent text-accent-ink border border-transparent hover:brightness-108 active:bg-accent-deep active:text-ink",
  outline:
    "bg-raised text-ink border border-line-strong hover:border-accent hover:bg-[color-mix(in_oklch,var(--surface-2),var(--accent)_10%)] active:brightness-95",
  quiet:
    "bg-transparent text-muted border border-transparent hover:text-ink hover:bg-raised active:brightness-95",
};

const SIZES: Record<ButtonSize, string> = {
  sm: "h-7 px-2.5 gap-1.5 text-xs rounded-sm",
  md: "h-9 px-3.5 gap-2 text-base rounded-sm",
  lg: "h-11 px-5 gap-2 text-base rounded-sm",
};

export type ButtonProps = React.ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: ButtonVariant;
  size?: ButtonSize;
  loading?: boolean;
  icon?: React.ReactNode;
};

export function Button({
  variant = "outline",
  size = "md",
  loading = false,
  icon,
  disabled,
  children,
  className = "",
  ...rest
}: ButtonProps) {
  const inert = disabled || loading;
  return (
    <button
      type="button"
      disabled={inert}
      aria-busy={loading || undefined}
      className={[
        "inline-flex items-center justify-center font-medium select-none",
        "transition-[background-color,border-color,filter,color] duration-[var(--dur-fast)]",
        "disabled:opacity-45 disabled:cursor-not-allowed disabled:hover:border-line-strong",
        "disabled:hover:bg-raised disabled:hover:brightness-100",
        VARIANTS[variant],
        SIZES[size],
        className,
      ].join(" ")}
      {...rest}
    >
      {loading ? <Spinner /> : icon}
      {children}
    </button>
  );
}

function Spinner() {
  return (
    <svg width="14" height="14" viewBox="0 0 24 24" aria-hidden="true" className="shrink-0">
      <circle cx="12" cy="12" r="9" fill="none" stroke="currentColor" strokeWidth="2.5" opacity="0.25" />
      <path
        d="M21 12a9 9 0 0 0-9-9"
        fill="none"
        stroke="currentColor"
        strokeWidth="2.5"
        strokeLinecap="round"
      >
        <animateTransform
          attributeName="transform"
          type="rotate"
          from="0 12 12"
          to="360 12 12"
          dur="0.7s"
          repeatCount="indefinite"
        />
      </path>
    </svg>
  );
}


export function Section({
  title,
  aside,
  children,
  id,
  numero,
}: {
  title: string;
  aside?: React.ReactNode;
  children: React.ReactNode;
  id?: string;
  numero?: string;
}) {
  return (
    <DocketSection id={id} numero={numero} titre={title} aside={aside}>
      {children}
    </DocketSection>
  );
}

export function Panel({
  children,
  className = "",
  tone = "surface",
}: {
  children: React.ReactNode;
  className?: string;
  tone?: "surface" | "raised";
}) {
  return (
    <div
      className={[
        "rounded-md border border-line",
        tone === "raised" ? "bg-raised" : "bg-surface",
        className,
      ].join(" ")}
    >
      {children}
    </div>
  );
}


type CalloutTone = "critical" | "high" | "ok" | "neutral";

const TONES: Record<CalloutTone, { border: string; background: string; accent: string }> = {
  critical: { border: "var(--sev-critical)", background: "var(--tint-critical)", accent: "var(--sev-critical)" },
  high: { border: "var(--sev-high)", background: "var(--tint-high)", accent: "var(--sev-high)" },
  ok: { border: "var(--ok)", background: "var(--tint-ok)", accent: "var(--ok)" },
  neutral: { border: "var(--border-strong)", background: "var(--surface-2)", accent: "var(--muted)" },
};

export function Callout({
  tone = "neutral",
  icon,
  title,
  children,
  role,
}: {
  tone?: CalloutTone;
  icon?: React.ReactNode;
  title: React.ReactNode;
  children?: React.ReactNode;
  role?: "alert" | "status";
}) {
  const palette = TONES[tone];
  return (
    <div
      role={role}
      className="print-keep rounded-md border px-4 py-3"
      style={{ borderColor: palette.border, background: palette.background }}
    >
      <div className="flex gap-3">
        {icon ? (
          <span className="mt-px shrink-0" style={{ color: palette.accent }}>
            {icon}
          </span>
        ) : null}
        <div className="min-w-0 flex-1">
          <p className="font-semibold text-ink">{title}</p>
          {children ? <div className="mt-1.5 text-muted">{children}</div> : null}
        </div>
      </div>
    </div>
  );
}


export function FactList({ children, columns = 2 }: { children: React.ReactNode; columns?: 1 | 2 | 3 }) {
  const layout = { 1: "sm:grid-cols-1", 2: "sm:grid-cols-2", 3: "sm:grid-cols-3" }[columns];
  return <dl className={`grid grid-cols-1 gap-x-8 gap-y-3.5 ${layout}`}>{children}</dl>;
}

export function Fact({
  label,
  children,
  mono = false,
  title,
}: {
  label: string;
  children: React.ReactNode;
  mono?: boolean;
  title?: string;
}) {
  return (
    <div className="min-w-0">
      <dt className="text-xs text-muted">{label}</dt>
      <dd className={`mt-0.5 text-ink ${mono ? "mono break-all" : ""}`} title={title}>
        {children}
      </dd>
    </div>
  );
}


export function Skeleton({ className = "" }: { className?: string }) {
  return <div className={`animate-breathe rounded-sm bg-raised ${className}`} />;
}

export function ErrorState({
  title,
  message,
  hint,
  onRetry,
}: {
  title: string;
  message: string;
  hint?: string;
  onRetry?: () => void;
}) {
  return (
    <div role="alert" className="mx-auto max-w-xl py-16 text-center">
      <span className="inline-flex text-critical">
        <IconWarning size={28} />
      </span>
      <h2 className="mt-3 text-lg font-semibold text-ink">{title}</h2>
      <p className="measure mx-auto mt-2 text-muted">{message}</p>
      {hint ? <p className="mono mx-auto mt-3 max-w-lg text-sm text-faint">{hint}</p> : null}
      {onRetry ? (
        <div className="mt-5 flex justify-center">
          <Button onClick={onRetry} icon={<IconRefresh size={15} />}>
            Réessayer
          </Button>
        </div>
      ) : null}
    </div>
  );
}

export function EmptyState({
  title,
  message,
  children,
}: {
  title: string;
  message: string;
  children?: React.ReactNode;
}) {
  return (
    <div className="mx-auto max-w-xl py-14 text-center">
      <span className="inline-flex text-faint">
        <IconInbox size={26} />
      </span>
      <h2 className="mt-3 text-lg font-semibold text-ink">{title}</h2>
      <p className="measure mx-auto mt-2 text-muted">{message}</p>
      {children ? <div className="mt-5 flex justify-center">{children}</div> : null}
    </div>
  );
}
