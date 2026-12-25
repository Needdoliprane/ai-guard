import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { CheckCircle2, AlertTriangle, Info, X, XCircle } from "lucide-react";
import { cn } from "./cn.ts";
import { useI18n } from "../i18n/index.tsx";

export type ToastTone = "success" | "error" | "warning" | "info";

interface ToastItem {
  id: number;
  tone: ToastTone;
  title: string;
  description?: string;
}

interface ToastContextValue {
  push: (toast: Omit<ToastItem, "id">) => void;
  success: (title: string, description?: string) => void;
  error: (title: string, description?: string) => void;
  info: (title: string, description?: string) => void;
  clear: () => void;
}

const ToastContext = createContext<ToastContextValue | null>(null);

export function ToastProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<ToastItem[]>([]);
  const [announcement, setAnnouncement] = useState("");
  const nextId = useRef(1);
  const announcementTimers = useRef(new Set<ReturnType<typeof setTimeout>>());
  const timers = useRef(new Map<number, ReturnType<typeof setTimeout>>());
  const regionRef = useRef<HTMLDivElement | null>(null);
  const focused = useRef(new Set<number>());
  const hovered = useRef(new Set<number>());

  useEffect(() => {
    const visible = new Set(items.map((item) => item.id));
    for (const [id, timer] of timers.current) {
      if (!visible.has(id)) {
        clearTimeout(timer);
        timers.current.delete(id);
      }
    }
    for (const id of focused.current) if (!visible.has(id)) focused.current.delete(id);
    for (const id of hovered.current) if (!visible.has(id)) hovered.current.delete(id);
  }, [items]);
  const closeBtnRefs = useRef(new Map<number, HTMLButtonElement | null>());
  const priorFocusRef = useRef<HTMLElement | null>(null);
  const { t } = useI18n();

  // UX-16: Promote non-modal toasts into the browser Top Layer via popover="manual"
  // (progressive enhancement with fixed z-50 fallback on older runtimes).
  useEffect(() => {
    const el = regionRef.current as (HTMLDivElement & { showPopover?: () => void; hidePopover?: () => void }) | null;
    if (!el || typeof el.showPopover !== "function" || typeof el.hidePopover !== "function") return;
    try {
      if (items.length > 0) {
        if (el.matches(":popover-open")) el.hidePopover();
        el.showPopover();
      } else if (el.matches(":popover-open")) {
        el.hidePopover();
      }
    } catch {
      // Fallback CSS keeps region positioned cleanly if Popover API rejects
    }
  }, [items.length]);

  const dismiss = useCallback((id: number, restoreFocus = false) => {
    const timer = timers.current.get(id);
    if (timer) {
      clearTimeout(timer);
      timers.current.delete(id);
    }
    setItems((prev) => {
      const remaining = prev.filter((item) => item.id !== id);
      if (restoreFocus) {
        const nextToast = remaining[remaining.length - 1];
        queueMicrotask(() => {
          if (nextToast) {
            closeBtnRefs.current.get(nextToast.id)?.focus();
          } else if (priorFocusRef.current?.isConnected) {
            priorFocusRef.current.focus();
            priorFocusRef.current = null;
          }
        });
      }
      return remaining;
    });
  }, []);

  const scheduleDismiss = useCallback(
    (id: number, ms: number) => {
      const existing = timers.current.get(id);
      if (existing) clearTimeout(existing);
      timers.current.set(
        id,
        setTimeout(() => {
          dismiss(id);
        }, ms),
      );
    },
    [dismiss],
  );

  const cancelAnnouncements = useCallback(() => {
    for (const timer of announcementTimers.current) clearTimeout(timer);
    announcementTimers.current.clear();
  }, []);
  useEffect(() => cancelAnnouncements, [cancelAnnouncements]);

  const clear = useCallback(() => {
    cancelAnnouncements();
    setAnnouncement("");
    for (const timer of timers.current.values()) {
      clearTimeout(timer);
    }
    timers.current.clear();
    focused.current.clear();
    hovered.current.clear();
    setItems([]);
  }, [cancelAnnouncements]);

  const push = useCallback(
    (toast: Omit<ToastItem, "id">) => {
      const id = nextId.current++;
      const reading = new Set([...focused.current, ...hovered.current]);
      setItems((prev) => {
        const next = [...prev];
        if (next.length >= 4) {
          const oldest = next.findIndex((item) => !reading.has(item.id));
          next.splice(Math.max(0, oldest), 1);
        }
        next.push({ ...toast, id });
        return next;
      });
      const spoken = toast.description ? `${toast.title}. ${toast.description}` : toast.title;
      setAnnouncement("");
      const announcementTimer = setTimeout(() => {
        announcementTimers.current.delete(announcementTimer);
        setAnnouncement(spoken);
      }, 20);
      announcementTimers.current.add(announcementTimer);
      // Announce via ariaNotify when supported (Modern Web Guidance)
      const doc = document as Document & { ariaNotify?: (msg: string) => void };
      if (typeof doc.ariaNotify === "function") {
        try {
          doc.ariaNotify(spoken);
        } catch {
          // live region handles fallback
        }
      }
      // UX-14: Auto-dismiss error toasts after 12s (paused on focus/hover per WCAG 2.2.1)
      // while non-error toasts dismiss after 4.5s; context/locale switches also call clear().
      scheduleDismiss(id, toast.tone === "error" ? 12000 : 4500);
    },
    [scheduleDismiss],
  );

  const api = useMemo<ToastContextValue>(
    () => ({
      push,
      success: (title, description) => push({ tone: "success", title, description }),
      error: (title, description) => push({ tone: "error", title, description }),
      info: (title, description) => push({ tone: "info", title, description }),
      clear,
    }),
    [clear, push],
  );

  return (
    <ToastContext.Provider value={api}>
      {children}
      {/* Pre-populated screen-reader live region fallback */}
      <div className="sr-only" role="status" aria-live="polite" aria-atomic="true">
        {announcement}
      </div>
      <div
        ref={regionRef}
        popover="manual"
        role="region"
        aria-label="Notifications"
        data-testid="toast-region"
        className="ag-toast-region"
      >
        {items.map((item) => {
          const Icon =
            item.tone === "success"
              ? CheckCircle2
              : item.tone === "error"
                ? XCircle
                : item.tone === "warning"
                  ? AlertTriangle
                  : Info;
          const iconColor =
            item.tone === "success"
              ? "text-[var(--emerald-solid)]"
              : item.tone === "error"
                ? "text-[var(--rose-solid)]"
                : item.tone === "warning"
                  ? "text-[var(--amber-solid)]"
                  : "text-[var(--indigo-solid)]";
          return (
            <div
              key={item.id}
              onFocus={(e) => {
                focused.current.add(item.id);
                if (e.relatedTarget instanceof HTMLElement && !regionRef.current?.contains(e.relatedTarget)) {
                  priorFocusRef.current = e.relatedTarget;
                }
                const timer = timers.current.get(item.id);
                if (timer) clearTimeout(timer);
              }}
              onMouseEnter={() => {
                hovered.current.add(item.id);
                const timer = timers.current.get(item.id);
                if (timer) clearTimeout(timer);
              }}
              onBlur={() => {
                focused.current.delete(item.id);
                if (hovered.current.has(item.id)) return;
                scheduleDismiss(item.id, item.tone === "error" ? 6000 : 3000);
              }}
              onMouseLeave={() => {
                hovered.current.delete(item.id);
                if (focused.current.has(item.id)) return;
                scheduleDismiss(item.id, item.tone === "error" ? 6000 : 3000);
              }}
              className={cn(
                "pointer-events-auto flex items-start gap-3 rounded-xl border border-[var(--border-strong)] bg-[var(--surface-raised)] p-3.5 shadow-[var(--shadow-md)]",
              )}
            >
              <Icon className={cn("h-5 w-5 shrink-0 mt-0.5", iconColor)} aria-hidden="true" />
              <div className="min-w-0 flex-1">
                <p className="text-sm font-medium text-[var(--ink)]">{item.title}</p>
                {item.description ? (
                  <p className="mt-0.5 text-xs text-[var(--ink-secondary)]">{item.description}</p>
                ) : null}
              </div>
              <button
                ref={(node) => {
                  if (node) closeBtnRefs.current.set(item.id, node);
                  else closeBtnRefs.current.delete(item.id);
                }}
                type="button"
                onClick={() => dismiss(item.id, true)}
                aria-label={t("close")}
                className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md text-[var(--ink-muted)] hover:bg-[var(--surface-hover)] hover:text-[var(--ink)] cursor-pointer"
              >
                <X className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            </div>
          );
        })}
      </div>
    </ToastContext.Provider>
  );
}

export function useToast(): ToastContextValue {
  const ctx = useContext(ToastContext);
  if (!ctx) throw new Error("useToast must be used within ToastProvider");
  return ctx;
}
