import * as Tabs from "@radix-ui/react-tabs";
import * as Switch from "@radix-ui/react-switch";
import * as Tooltip from "@radix-ui/react-tooltip";
import * as DropdownMenu from "@radix-ui/react-dropdown-menu";
import { Check, ChevronDown } from "lucide-react";
import { useId, type ReactNode } from "react";
import { cn } from "./cn.ts";

export { Tabs, DropdownMenu };

export function TooltipProvider({ children }: { children: ReactNode }) {
  return <Tooltip.Provider delayDuration={250}>{children}</Tooltip.Provider>;
}

export function InfoTooltip({ content, children }: { content: ReactNode; children: ReactNode }) {
  return (
    <Tooltip.Root>
      <Tooltip.Trigger asChild>{children}</Tooltip.Trigger>
      <Tooltip.Portal>
        <Tooltip.Content
          sideOffset={6}
          className="z-50 max-w-xs rounded-lg border border-[var(--border-strong)] bg-[var(--nav-bg)] px-2.5 py-1.5 text-xs text-[var(--nav-ink)] shadow-[var(--shadow-md)]"
        >
          {content}
        </Tooltip.Content>
      </Tooltip.Portal>
    </Tooltip.Root>
  );
}

export function ToggleSwitch({
  checked,
  onCheckedChange,
  disabled,
  id,
  "aria-label": ariaLabel,
}: {
  checked: boolean;
  onCheckedChange: (checked: boolean) => void;
  disabled?: boolean;
  id?: string;
  "aria-label"?: string;
}) {
  return (
    <Switch.Root
      id={id}
      checked={checked}
      onCheckedChange={onCheckedChange}
      disabled={disabled}
      aria-label={ariaLabel}
      className={cn(
        "relative inline-flex h-5 w-9 shrink-0 cursor-pointer items-center rounded-full border border-transparent transition-colors",
        "disabled:cursor-not-allowed disabled:opacity-50",
        checked ? "bg-[var(--primary)]" : "bg-[var(--border-strong)]",
      )}
    >
      <Switch.Thumb
        className={cn(
          "pointer-events-none block h-4 w-4 rounded-full bg-[var(--surface)] shadow-sm transition-transform",
          checked ? "translate-x-4" : "translate-x-0.5",
        )}
      />
    </Switch.Root>
  );
}

export interface SelectOption {
  value: string;
  label: string;
  hint?: string;
}

/**
 * Strict-CSP-safe accessible select built on Radix DropdownMenu (`modal={false}` + RadioGroup).
 * Provides full keyboard navigation, screen-reader semantics, and ZERO dynamic `<style>` injection
 * (100% compatible with strict `style-src 'self'` without `'unsafe-inline'`).
 */
export function RadixSelect({
  value,
  onValueChange,
  options,
  placeholder,
  disabled,
  ariaLabel,
  className,
}: {
  value: string;
  onValueChange: (val: string) => void;
  options: SelectOption[];
  placeholder: string;
  disabled?: boolean;
  ariaLabel?: string;
  className?: string;
}) {
  const current = options.find((o) => o.value === value);
  const labelId = useId();
  const displayed = current?.label ?? placeholder;
  const name = ariaLabel?.trim();
  const describeChoice = name && name !== displayed && !name.endsWith(" " + displayed);
  return (
    <DropdownMenu.Root modal={false}>
      <DropdownMenu.Trigger asChild disabled={disabled}>
        <button
          type="button"
          disabled={disabled}
          aria-label={ariaLabel}
          aria-describedby={describeChoice ? labelId : undefined}
          className={cn(
            "inline-flex h-9 items-center justify-between gap-2 rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3 text-sm text-[var(--ink)] shadow-[var(--shadow-xs)] hover:bg-[var(--surface-hover)] cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed",
            className,
          )}
        >
          <span id={labelId} className={cn("truncate", !current && "text-[var(--ink-muted)]")}>
            {displayed}
          </span>
          <ChevronDown className="h-4 w-4 shrink-0 text-[var(--ink-muted)]" aria-hidden="true" />
        </button>
      </DropdownMenu.Trigger>
      <DropdownMenu.Portal>
        <DropdownMenu.Content
          align="start"
          sideOffset={4}
          className="z-50 max-h-64 min-w-[180px] overflow-y-auto rounded-xl border border-[var(--border-strong)] bg-[var(--surface-raised)] p-1 shadow-[var(--shadow-md)]"
        >
          <DropdownMenu.RadioGroup value={value} onValueChange={onValueChange}>
            {options.map((opt) => (
              <DropdownMenu.RadioItem
                key={opt.value}
                value={opt.value}
                className="relative flex cursor-pointer select-none items-center justify-between gap-3 rounded-lg px-3 py-2 text-sm text-[var(--ink)] outline-none data-[highlighted]:bg-[var(--surface-hover)] data-[state=checked]:font-medium"
              >
                <div className="min-w-0">
                  <span className="block truncate">{opt.label}</span>
                  {opt.hint ? <p className="text-xs text-[var(--ink-muted)]">{opt.hint}</p> : null}
                </div>
                <DropdownMenu.ItemIndicator>
                  <Check className="h-4 w-4 text-[var(--emerald-solid)] shrink-0" aria-hidden="true" />
                </DropdownMenu.ItemIndicator>
              </DropdownMenu.RadioItem>
            ))}
          </DropdownMenu.RadioGroup>
        </DropdownMenu.Content>
      </DropdownMenu.Portal>
    </DropdownMenu.Root>
  );
}
