import { formatRelativeTime, type relativeTimeFormats } from "../human-display.ts";
import { useI18n } from "../i18n/index.tsx";
import { cn } from "./cn.ts";

export function RelativeTime({
  iso,
  className,
  formats,
}: {
  iso: string | null | undefined;
  className?: string;
  formats?: ReturnType<typeof relativeTimeFormats>;
}) {
  const { locale } = useI18n();
  const { relative, exact } = formatRelativeTime(iso, locale, undefined, formats);
  return (
    <time
      dateTime={iso ?? undefined}
      title={exact}
      className={cn("tabular-nums whitespace-nowrap", className)}
    >
      {relative}
    </time>
  );
}
