import { formatRelativeTime } from "../human-display.ts";
import { useI18n } from "../i18n/index.tsx";
import { cn } from "./cn.ts";

export function RelativeTime({
  iso,
  className,
}: {
  iso: string | null | undefined;
  className?: string;
}) {
  const { locale } = useI18n();
  const { relative, exact } = formatRelativeTime(iso, locale);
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
