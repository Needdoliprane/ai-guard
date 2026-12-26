import { useEffect, useId, useMemo, useRef, useState } from "react";
import { Check, ChevronDown, Plus, Search, X } from "lucide-react";
import { Badge } from "./Badge.tsx";
import { cn } from "./cn.ts";
import { useI18n } from "../i18n/index.tsx";

function comparable(text: string) {
  return text.normalize("NFC").toLowerCase();
}

export interface ComboboxOption {
  value: string;
  label: string;
  hint?: string;
  badge?: string;
  keywords?: string;
}

/**
 * Accessible, filterable Select / Combobox built strictly without inline styles or portals
 * that inject `<style>` tags (100% compatible with strict `style-src 'self'` CSP).
 * Supports instant filtering, optional custom entry, and full keyboard navigation.
 */
export function Combobox({
  value,
  onChange,
  options,
  placeholder,
  searchPlaceholder,
  emptyLabel,
  ariaLabel,
  disabled = false,
  allowCustom = false,
  customOptionLabel,
  className,
  dataTestId,
}: {
  value: string;
  onChange: (nextValue: string, matchedOption?: ComboboxOption) => void;
  options: ComboboxOption[];
  placeholder: string;
  searchPlaceholder?: string;
  emptyLabel?: string;
  ariaLabel: string;
  disabled?: boolean;
  allowCustom?: boolean;
  customOptionLabel?: (query: string) => string;
  className?: string;
  dataTestId?: string;
}) {
  const { locale, t } = useI18n();
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [cursor, setCursor] = useState<{
    index: number;
    value: string | undefined;
    query: string;
  } | null>(null);
  const containerRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const listboxId = useId();

  const selectedOption = useMemo(
    () => options.find((opt) => opt.value === value) ?? null,
    [options, value],
  );

  const filtered = useMemo(() => {
    const term = comparable(query.trim());
    if (!term) return options;
    return options.filter((opt) =>
      comparable(`${opt.label} ${opt.value} ${opt.hint ?? ""} ${opt.badge ?? ""} ${opt.keywords ?? ""}`)
        .includes(term),
    );
  }, [options, query]);

  const trimmedQuery = query.trim();
  const canUseCustom = useMemo(() => {
    if (!allowCustom || !trimmedQuery) return false;
    const candidate = comparable(trimmedQuery);
    return !options.some((opt) => comparable(opt.value) === candidate);
  }, [allowCustom, options, trimmedQuery]);

  const totalCount = filtered.length + (canUseCustom ? 1 : 0);
  const lastIndex = Math.max(0, totalCount - 1);
  const requestedIndex = useMemo(() => {
    if (!cursor || cursor.query !== query) return 0;
    if (cursor.value === undefined && canUseCustom) return filtered.length;
    if (cursor.value !== undefined && filtered[cursor.index]?.value === cursor.value) return cursor.index;
    const requested = cursor.value ?? trimmedQuery;
    const exact = filtered.findIndex((opt) => opt.value === requested);
    if (exact >= 0) return exact;
    if (cursor.value !== undefined) return cursor.index;

    // A matching option can replace a custom entry during a refresh.
    const candidate = trimmedQuery.normalize("NFC").toLowerCase();
    const match = filtered.findIndex((opt) => opt.value.normalize("NFC").toLowerCase() === candidate);
    return match < 0 ? cursor.index : match;
  }, [cursor, query, filtered, canUseCustom, trimmedQuery]);
  const activeIndex = Math.max(0, Math.min(requestedIndex, lastIndex));
  const setActiveIndex = (index: number) => setCursor({ index, value: filtered[index]?.value, query });

  useEffect(() => {
    if (!open || totalCount === 0) {
      if (cursor) setCursor(null);
      return;
    }
    const value = filtered[activeIndex]?.value;
    if (cursor?.index !== activeIndex || cursor.value !== value || cursor.query !== query) {
      setCursor({ index: activeIndex, value, query });
    }
  }, [open, query, cursor, totalCount, activeIndex, filtered]);

  useEffect(() => {
    if (!open) return;
    const onOutsideClick = (event: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(event.target as Node)) {
        setOpen(false);
      }
    };
    document.addEventListener("mousedown", onOutsideClick);
    return () => document.removeEventListener("mousedown", onOutsideClick);
  }, [open]);

  useEffect(() => {
    if (disabled) setOpen(false);
  }, [disabled]);

  const openPanel = () => {
    if (disabled) return;
    setOpen(true);
    setQuery("");
    queueMicrotask(() => inputRef.current?.focus());
  };

  const closeAndRefocus = () => {
    setOpen(false);
    triggerRef.current?.focus();
  };

  const commitOption = (opt: ComboboxOption) => {
    onChange(opt.value, opt);
    closeAndRefocus();
    setQuery("");
  };

  const commitCustom = () => {
    if (!trimmedQuery) return;
    onChange(trimmedQuery);
    closeAndRefocus();
    setQuery("");
  };

  const activeDescendantId =
    open && totalCount > 0 ? `${listboxId}-opt-${activeIndex}` : undefined;

  useEffect(() => {
    if (!activeDescendantId) return;
    const active = inputRef.current?.ownerDocument?.getElementById?.(activeDescendantId);
    if (!active) return;
    const list = active.parentElement;
    if (!list) return;
    const item = active.getBoundingClientRect();
    const box = list.getBoundingClientRect();
    if (item.top < box.top) list.scrollTop += item.top - box.top;
    else if (item.bottom > box.bottom) list.scrollTop += item.bottom - box.bottom;
  }, [activeDescendantId, query]);

  return (
    <div
      ref={containerRef}
      className={cn("relative", className)}
      onBlur={(event) => {
        if (open && !event.currentTarget.contains(event.relatedTarget)) setOpen(false);
      }}
    >
      <button
        type="button"
        role="combobox"
        ref={triggerRef}
        aria-expanded={open}
        aria-controls={listboxId}
        aria-haspopup="listbox"
        aria-label={ariaLabel}
        disabled={disabled}
        data-testid={dataTestId}
        onClick={() => (open ? setOpen(false) : openPanel())}
        className={cn(
          "flex h-10 w-full items-center justify-between gap-2 rounded-xl border border-[var(--border-strong)] bg-[var(--surface)] px-3 text-left text-sm text-[var(--ink)] shadow-[var(--shadow-xs)] transition-colors hover:bg-[var(--surface-hover)] cursor-pointer disabled:cursor-not-allowed disabled:opacity-50",
        )}
      >
        <span className="flex min-w-0 flex-1 items-center gap-2">
          <span className={cn("truncate", !selectedOption && !value && "text-[var(--ink-muted)]")}>
            {selectedOption ? selectedOption.label : value || placeholder}
          </span>
          {selectedOption?.badge ? <Badge tone="neutral">{selectedOption.badge}</Badge> : null}
        </span>
        <ChevronDown
          className={cn("h-4 w-4 shrink-0 text-[var(--ink-muted)] transition-transform", open && "rotate-180")}
          aria-hidden="true"
        />
      </button>

      {open ? (
        <div
          className="absolute left-0 right-0 top-full z-40 mt-1.5 rounded-xl border border-[var(--border-strong)] bg-[var(--surface-raised)] p-1.5 shadow-[var(--shadow-md)]"
          data-testid={dataTestId ? `${dataTestId}-panel` : undefined}
          onKeyDown={(event) => {
            if (event.key !== "Escape" || event.nativeEvent?.isComposing) return;
            event.preventDefault();
            event.stopPropagation();
            closeAndRefocus();
          }}
        >
          <div className="relative mb-1.5">
            <Search
              className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[var(--ink-muted)]"
              aria-hidden="true"
            />
            <input
              ref={inputRef}
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              onKeyDown={(e) => {
                if (e.nativeEvent?.isComposing) return;
                if (e.key === "Escape") {
                  e.preventDefault();
                  e.stopPropagation();
                  closeAndRefocus();
                } else if (e.key === "ArrowDown") {
                  e.preventDefault();
                  setActiveIndex(totalCount === 0 ? 0 : (activeIndex + 1) % totalCount);
                } else if (e.key === "ArrowUp") {
                  e.preventDefault();
                  setActiveIndex(totalCount === 0 ? 0 : (activeIndex - 1 + totalCount) % totalCount);
                } else if (e.key === "Home") {
                  e.preventDefault();
                  setActiveIndex(0);
                } else if (e.key === "End") {
                  e.preventDefault();
                  setActiveIndex(Math.max(0, totalCount - 1));
                } else if (e.key === "Enter") {
                  e.preventDefault();
                  if (activeIndex < filtered.length && filtered[activeIndex]) {
                    commitOption(filtered[activeIndex]);
                  } else if (canUseCustom) {
                    commitCustom();
                  }
                }
              }}
              autoComplete="off"
              autoCapitalize="none"
              spellCheck={false}
              placeholder={
                searchPlaceholder ??
                (locale === "fr" ? "Filtrer ou rechercher…" : "Filter or search…")
              }
              aria-label={ariaLabel}
              aria-controls={listboxId}
              aria-activedescendant={activeDescendantId}
              data-testid={dataTestId ? `${dataTestId}-search` : undefined}
              className="h-9 w-full rounded-lg border border-[var(--border)] bg-[var(--bg)] pl-8 pr-8 text-xs text-[var(--ink)] placeholder:text-[var(--ink-muted)]"
            />
            {query ? (
              <button
                type="button"
                onClick={() => {
                  setQuery("");
                  inputRef.current?.focus();
                }}
                aria-label={t("clearSearch")}
                className="absolute right-2 top-1/2 -translate-y-1/2 flex h-5 w-5 items-center justify-center rounded text-[var(--ink-muted)] hover:text-[var(--ink)] cursor-pointer"
              >
                <X className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            ) : null}
          </div>

          <ul
            id={listboxId}
            role="listbox"
            aria-label={ariaLabel}
            className="max-h-60 overflow-y-auto space-y-0.5"
          >
            {filtered.length === 0 && !canUseCustom ? (
              <li className="px-3 py-4 text-center text-xs text-[var(--ink-muted)]">
                {emptyLabel ?? t("noResults")}
              </li>
            ) : null}

            {filtered.map((opt, idx) => {
              const selected = opt.value === value;
              const active = idx === activeIndex;
              return (
                <li
                  key={opt.value}
                  id={`${listboxId}-opt-${idx}`}
                  role="option"
                  aria-selected={selected}
                >
                  <button
                    type="button"
                    onMouseMove={() => { if (!active) setActiveIndex(idx); }}
                    onClick={() => commitOption(opt)}
                    data-testid={dataTestId ? `${dataTestId}-option-${opt.value}` : undefined}
                    className={cn(
                      "flex w-full items-center justify-between gap-2.5 rounded-lg px-2.5 py-2 text-left text-xs transition-colors cursor-pointer",
                      active
                        ? "bg-[var(--accent)] text-[var(--accent-ink)]"
                        : "text-[var(--ink)] hover:bg-[var(--surface-hover)]",
                    )}
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2">
                        <span className={cn("truncate", selected && "font-semibold")}>{opt.label}</span>
                        {opt.badge ? (
                          <span className="shrink-0 rounded-md border border-current/20 px-1.5 py-0.2 text-[10px] opacity-80">
                            {opt.badge}
                          </span>
                        ) : null}
                      </div>
                      {opt.hint ? (
                        <p className={cn("mt-0.5 truncate text-[11px]", active ? "opacity-80" : "text-[var(--ink-muted)]")}>
                          {opt.hint}
                        </p>
                      ) : null}
                    </div>
                    {selected ? <Check className="h-3.5 w-3.5 shrink-0" aria-hidden="true" /> : null}
                  </button>
                </li>
              );
            })}

            {canUseCustom ? (
              <li
                id={`${listboxId}-opt-${filtered.length}`}
                role="option"
                aria-selected={false}
              >
                <button
                  type="button"
                  onMouseMove={() => { if (activeIndex !== filtered.length) setActiveIndex(filtered.length); }}
                  onClick={commitCustom}
                  data-testid={dataTestId ? `${dataTestId}-custom` : undefined}
                  className={cn(
                    "flex w-full items-center gap-2 rounded-lg border-t border-[var(--border)] px-2.5 py-2 text-left text-xs font-medium cursor-pointer",
                    activeIndex === filtered.length
                      ? "bg-[var(--accent)] text-[var(--accent-ink)]"
                      : "text-[var(--ink)] hover:bg-[var(--surface-hover)]",
                  )}
                >
                  <Plus className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  <span className="truncate">
                    {customOptionLabel
                      ? customOptionLabel(trimmedQuery)
                      : locale === "fr"
                        ? `Saisie personnalisée : ${trimmedQuery}`
                        : `Custom entry: ${trimmedQuery}`}
                  </span>
                </button>
              </li>
            ) : null}
          </ul>
        </div>
      ) : null}
    </div>
  );
}
