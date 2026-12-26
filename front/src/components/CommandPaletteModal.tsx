import { useEffect, useId, useMemo, useRef, useState, type ReactNode } from "react";
import { CornerDownLeft, Search } from "lucide-react";
import { NativeDialog } from "../ui/Dialog.tsx";
import { cn } from "../ui/cn.ts";
import { useI18n } from "../i18n/index.tsx";

export interface PaletteAction {
  id: string;
  label: string;
  group: string;
  keywords?: string;
  icon?: ReactNode;
  onSelect: () => void;
}

export function CommandPaletteModal({
  open,
  onClose,
  actions,
}: {
  open: boolean;
  onClose: () => void;
  actions: PaletteAction[];
}) {
  const [query, setQuery] = useState("");
  const [cursor, setCursor] = useState<{ index: number; id: string; query: string } | null>(null);
  const listRef = useRef<HTMLUListElement>(null);
  const listId = useId();
  const fieldRef = useRef<HTMLInputElement>(null);
  const focusedRow = useRef<HTMLButtonElement | null>(null);
  const { t } = useI18n();

  useEffect(() => {
    if (open) {
      setQuery("");
      setCursor(null);
    }
  }, [open]);

  const filtered = useMemo(() => {
    const term = query.trim().normalize("NFC").toLowerCase();
    if (!term) return actions;
    return actions.filter((a) =>
      `${a.label} ${a.group} ${a.keywords ?? ""}`.normalize("NFC").toLowerCase().includes(term),
    );
  }, [actions, query]);
  const lastIndex = Math.max(0, filtered.length - 1);
  const selection = cursor?.query === query ? cursor : null;
  const requested = selection?.index ?? 0;
  const updated = selection && filtered[requested]?.id !== selection.id
    ? filtered.findIndex((item) => item.id === selection.id)
    : requested;
  const activeIndex = Math.min(lastIndex, updated < 0 ? requested : updated);
  const active = filtered[activeIndex];
  const setActiveIndex = (index: number) => {
    if (filtered[index]) setCursor({ index, id: filtered[index].id, query });
  };

  useEffect(() => {
    if (open && focusedRow.current && !focusedRow.current.isConnected) {
      focusedRow.current = null;
      if (document.activeElement === document.body) fieldRef.current?.focus();
    }
    if (!open || !active) {
      if (cursor) setCursor(null);
      return;
    }
    if (cursor?.index !== activeIndex || cursor.id !== active.id || cursor.query !== query) {
      setCursor({ index: activeIndex, id: active.id, query });
    }
    const row = listRef.current?.children[activeIndex];
    row?.scrollIntoView({ block: "nearest" });
  }, [open, query, activeIndex, active, cursor]);

  const runSelected = (item: PaletteAction | undefined) => {
    if (!item) return;
    onClose();
    item.onSelect();
  };

  const activeOptionId = filtered[activeIndex] ? `palette-opt-${filtered[activeIndex].id}` : undefined;

  return (
    <NativeDialog open={open} onClose={onClose} title={t("searchShortcut")} className="max-w-lg" dataTestId="command-palette-modal">
      <div className="space-y-3">
        <div className="relative">
          <Search
            className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-[var(--ink-muted)]"
            aria-hidden="true"
          />
          <input
            type="search"
            data-dialog-focus
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            data-testid="palette-search-input"
            onKeyDown={(e) => {
              if (e.nativeEvent.isComposing) return;
              if (e.key === "ArrowDown") {
                e.preventDefault();
                setActiveIndex(Math.min(lastIndex, activeIndex + 1));
              } else if (e.key === "ArrowUp") {
                e.preventDefault();
                setActiveIndex(Math.max(0, activeIndex - 1));
              } else if (e.key === "Enter") {
                e.preventDefault();
                runSelected(filtered[activeIndex]);
              }
            }}
            placeholder={t("searchShortcut")}
            aria-label={t("searchShortcut")}
            ref={fieldRef}
            aria-controls={listId}
            aria-activedescendant={activeOptionId}
            className="h-10 w-full rounded-xl border border-[var(--border-strong)] bg-[var(--surface)] pl-9 pr-3 text-sm text-[var(--ink)] placeholder:text-[var(--ink-muted)]"
          />
        </div>

        <ul id={listId} ref={listRef} className="max-h-72 overflow-y-auto space-y-1" role="listbox" aria-label={t("searchShortcut")}>
          {filtered.length === 0 ? (
            <li className="py-8 text-center text-xs text-[var(--ink-muted)]">{t("noResults")}</li>
          ) : (
            filtered.map((item, idx) => (
              <li key={item.id} id={`palette-opt-${item.id}`} role="option" aria-selected={idx === activeIndex}>
                <button
                  type="button"
                  onClick={() => runSelected(item)}
                  tabIndex={idx === activeIndex ? 0 : -1}
                  onFocus={(event) => {
                    focusedRow.current = event.currentTarget;
                    setActiveIndex(idx);
                  }}
                  onBlur={(event) => {
                    if (event.relatedTarget) focusedRow.current = null;
                  }}
                  onMouseMove={() => {
                    if (idx !== activeIndex && !listRef.current?.contains(document.activeElement)) {
                      setActiveIndex(idx);
                    }
                  }}
                  onKeyDown={(event) => {
                    if (event.nativeEvent.isComposing || !["ArrowUp", "ArrowDown"].includes(event.key)) return;
                    event.preventDefault();
                    const next = event.key === "ArrowUp" ? Math.max(0, idx - 1) : Math.min(lastIndex, idx + 1);
                    listRef.current?.children[next]?.querySelector("button")?.focus();
                  }}
                  data-testid={`palette-action-${item.id}`}
                  className={cn(
                    "flex w-full items-center justify-between gap-3 rounded-xl px-3 py-2.5 text-left text-sm transition-colors cursor-pointer",
                    idx === activeIndex
                      ? "bg-[var(--accent)] text-[var(--accent-ink)] font-medium"
                      : "text-[var(--ink)] hover:bg-[var(--surface-hover)]",
                  )}
                >
                  <span className="flex items-center gap-2.5 min-w-0">
                    {item.icon ? <span className="shrink-0 opacity-80">{item.icon}</span> : null}
                    <span className="truncate">{item.label}</span>
                  </span>
                  <span className="flex items-center gap-2 shrink-0 text-xs opacity-70">
                    <span>{item.group}</span>
                    {idx === activeIndex ? <CornerDownLeft className="h-3.5 w-3.5" aria-hidden="true" /> : null}
                  </span>
                </button>
              </li>
            ))
          )}
        </ul>
      </div>
    </NativeDialog>
  );
}
