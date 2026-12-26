import { useEffect, useId, useRef, type ReactNode } from "react";
import { X } from "lucide-react";
import { Button } from "./Button.tsx";
import { cn } from "./cn.ts";
import { useI18n } from "../i18n/index.tsx";

export interface NativeDialogProps {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  subtitle?: ReactNode;
  variant?: "modal" | "drawer" | "drawer-left";
  children: ReactNode;
  footer?: ReactNode;
  className?: string;
  dataTestId?: string;
}

/**
 * Accessible top-layer modal/drawer using native <dialog> + showModal() per Modern Web Guidance.
 * Benefits: native Esc handling, focus containment, inert background, focus restoration,
 * and ZERO dynamic <style> injection (100% compatible with strict `style-src 'self'`).
 */
export function NativeDialog({
  open,
  onClose,
  title,
  subtitle,
  variant = "modal",
  children,
  footer,
  className,
  dataTestId,
}: NativeDialogProps) {
  const ref = useRef<HTMLDialogElement>(null);
  const programmaticCloseRef = useRef(false);
  const titleId = useId();
  const { t } = useI18n();

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    if (open) {
      programmaticCloseRef.current = false;
      if (!el.open) {
        try {
          el.showModal();
        } catch {
          el.setAttribute("open", "");
        }
        // React mounts the children before the closed native dialog can receive focus.
        el.querySelector<HTMLElement>("[data-dialog-focus]:not(:disabled)")?.focus();
      }
    } else if (el.open) {
      programmaticCloseRef.current = true;
      el.close();
    }
  }, [open]);

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const handleClose = () => {
      el.returnValue = "";
      if (programmaticCloseRef.current || el.open) {
        programmaticCloseRef.current = false;
        return;
      }
      onClose();
    };
    // Backdrop click light-dismiss fallback (for browsers without closedby="any")
    let pressedOutside = false;
    const isOutside = (e: PointerEvent) => {
      const r = el.getBoundingClientRect();
      return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
    };
    const onPointerDown = (e: PointerEvent) => {
      pressedOutside = isOutside(e);
    };
    const onPointerUp = (e: PointerEvent) => {
      if (pressedOutside && isOutside(e)) el.close();
      pressedOutside = false;
    };
    el.addEventListener("close", handleClose);
    el.addEventListener("pointerdown", onPointerDown);
    el.addEventListener("pointerup", onPointerUp);
    return () => {
      el.removeEventListener("close", handleClose);
      el.removeEventListener("pointerdown", onPointerDown);
      el.removeEventListener("pointerup", onPointerUp);
    };
  }, [onClose]);

  const variantClass =
    variant === "drawer"
      ? "ag-drawer"
      : variant === "drawer-left"
        ? "ag-drawer ag-drawer-left"
        : "ag-dialog";

  const isDarkDrawer = variant === "drawer-left";

  return (
    <dialog
      ref={ref}
      aria-labelledby={titleId}
      data-testid={dataTestId}
      className={cn(variantClass, className)}
      {...({ closedby: "any" } as Record<string, string>)}
    >
      {open ? (
        <>
          <div
            className={cn(
              "flex items-start justify-between gap-3 px-5 py-4 border-b shrink-0",
              isDarkDrawer ? "border-[var(--nav-border)]" : "border-[var(--border)]",
            )}
          >
            <div className="min-w-0">
              <h2
                id={titleId}
                className={cn(
                  "text-base font-semibold tracking-tight",
                  isDarkDrawer ? "text-[var(--nav-ink)]" : "text-[var(--ink)]",
                )}
              >
                {title}
              </h2>
              {subtitle ? (
                <p className={cn("mt-0.5 text-xs", isDarkDrawer ? "text-[var(--nav-muted)]" : "text-[var(--ink-muted)]")}>
                  {subtitle}
                </p>
              ) : null}
            </div>
            <button
              type="button"
              onClick={() => ref.current?.close()}
              aria-label={t("close")}
              className={cn(
                "flex h-8 w-8 shrink-0 items-center justify-center rounded-lg transition-colors cursor-pointer",
                isDarkDrawer
                  ? "text-[var(--nav-muted)] hover:bg-[var(--nav-surface)] hover:text-[var(--nav-ink)]"
                  : "text-[var(--ink-muted)] hover:bg-[var(--surface-hover)] hover:text-[var(--ink)]",
              )}
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>
          <div className="flex-1 overflow-y-auto px-5 py-4">{children}</div>
          {footer ? (
            <div
              className={cn(
                "flex flex-wrap items-center justify-end gap-2 px-5 py-3.5 border-t shrink-0",
                isDarkDrawer ? "border-[var(--nav-border)]" : "border-[var(--border)] bg-[var(--bg-subtle)]",
              )}
            >
              {footer}
            </div>
          ) : null}
        </>
      ) : null}
    </dialog>
  );
}

export function ConfirmDialog({
  open,
  onClose,
  onConfirm,
  title,
  body,
  confirmLabel,
  confirmVariant = "primary",
  loading = false,
  dataTestId,
  children,
}: {
  open: boolean;
  onClose: () => void;
  onConfirm: () => void;
  title: string;
  body: string;
  confirmLabel: string;
  confirmVariant?: "primary" | "accent" | "danger";
  loading?: boolean;
  dataTestId?: string;
  children?: ReactNode;
}) {
  const { t } = useI18n();
  return (
    <NativeDialog
      open={open}
      onClose={onClose}
      title={title}
      dataTestId={dataTestId}
      footer={
        <>
          {/* Autofocus on the safe action (Cancel) per Modern Web Guidance */}
          <Button
            variant="secondary"
            onClick={onClose}
            data-dialog-focus
            disabled={loading}
            data-testid={dataTestId ? `${dataTestId}-cancel` : undefined}
          >
            {t("cancel")}
          </Button>
          <Button
            variant={confirmVariant}
            onClick={onConfirm}
            loading={loading}
            data-testid={dataTestId ? `${dataTestId}-confirm` : undefined}
          >
            {confirmLabel}
          </Button>
        </>
      }
    >
      <p className="text-sm text-[var(--ink-secondary)] leading-relaxed">{body}</p>
      {children ? <div className="mt-4">{children}</div> : null}
    </NativeDialog>
  );
}
