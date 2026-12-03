"use client";

import { useEffect, useRef, RefObject } from "react";

const FOCUSABLE_SELECTOR =
  'a[href], button:not([disabled]), textarea:not([disabled]), input:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])';

/**
 * Shared accessible dialog lifecycle hook:
 * - Locks body scroll while open
 * - Traps Tab / Shift+Tab focus within the dialog container
 * - Closes on Escape
 * - Restores focus to the previously focused trigger element on close
 */
export function useDialogLifecycle(
  isOpen: boolean,
  onClose: () => void,
  dialogRef: RefObject<HTMLElement | null>
): void {
  const previousFocusRef = useRef<HTMLElement | null>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  useEffect(() => {
    if (!isOpen) return;

    previousFocusRef.current = document.activeElement as HTMLElement | null;
    const activeCount = Number(document.body.dataset.veydrisDialogCount || "0");
    if (activeCount === 0) {
      document.body.dataset.veydrisPrevOverflow = document.body.style.overflow;
      document.body.style.overflow = "hidden";
    }
    document.body.dataset.veydrisDialogCount = String(activeCount + 1);

    const focusTimer = setTimeout(() => {
      const container = dialogRef.current;
      if (!container) return;
      const bodyScope = container.querySelector<HTMLElement>("[data-dialog-body]") || container;
      const bodyFocusables = bodyScope.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR);
      const allFocusables = container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR);
      const target = bodyFocusables[0] || allFocusables[0];
      if (target) {
        target.focus();
      } else {
        container.focus();
      }
    }, 0);

    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onCloseRef.current();
        return;
      }
      if (e.key !== "Tab") return;

      const container = dialogRef.current;
      if (!container) return;
      const focusables = Array.from(
        container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)
      ).filter((el) => el.offsetParent !== null);

      if (focusables.length === 0) {
        e.preventDefault();
        return;
      }

      const first = focusables[0];
      const last = focusables[focusables.length - 1];

      if (e.shiftKey && document.activeElement === first) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    };

    window.addEventListener("keydown", handleKeyDown);
    return () => {
      clearTimeout(focusTimer);
      const nextCount = Math.max(0, Number(document.body.dataset.veydrisDialogCount || "1") - 1);
      document.body.dataset.veydrisDialogCount = String(nextCount);
      if (nextCount === 0) {
        document.body.style.overflow = document.body.dataset.veydrisPrevOverflow || "";
        delete document.body.dataset.veydrisDialogCount;
        delete document.body.dataset.veydrisPrevOverflow;
      }
      window.removeEventListener("keydown", handleKeyDown);
      if (previousFocusRef.current && typeof previousFocusRef.current.focus === "function") {
        previousFocusRef.current.focus();
      }
    };
  }, [isOpen, dialogRef]);
}
