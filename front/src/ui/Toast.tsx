import { createContext, useCallback, useContext, useMemo, useRef, useState, type ReactNode } from "react";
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
  const timers = useRef(new Map<number, ReturnType<typeof setTimeout>>());
  const { t } = useI18n();

  const dismiss = useCallback((id: number) => {
    const timer = timers.current.get(id);
    if (timer) {
      clearTimeout(timer);
      timers.current.delete(id);
    }
    setItems((prev) => prev.filter((item) => item.id !== id));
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

  const clear = useCallback(() => {
    for (const timer of timers.current.values()) {
      clearTimeout(timer);
    }
    timers.current.clear();
    setItems([]);
  }, []);

  const push = useCallback(
    (toast: Omit<ToastItem, "id">) => {
      const id = nextId.current++;
      setItems((prev) => [...prev.slice(-3), { ...toast, id }]);
      const spoken = toast.description ? `${toast.title}. ${toast.description}` : toast.title;
      setAnnouncement("");
      setTimeout(() => setAnnouncement(spoken), 20);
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
        role="region"
        aria-label="Notifications"
        className="fixed bottom-4 right-4 z-50 flex flex-col gap-2 max-w-[min(380px,calc(100vw-2rem))] w-full pointer-events-none"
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
              onFocus={() => {
                const timer = timers.current.get(item.id);
                if (timer) clearTimeout(timer);
              }}
              onMouseEnter={() => {
                const timer = timers.current.get(item.id);
                if (timer) clearTimeout(timer);
              }}
              onBlur={() => {
                scheduleDismiss(item.id, item.tone === "error" ? 6000 : 3000);
              }}
              onMouseLeave={() => {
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
                type="button"
                onClick={() => dismiss(item.id)}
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
