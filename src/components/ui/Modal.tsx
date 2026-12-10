"use client";

import React, { useId, useRef } from "react";
import { X } from "lucide-react";
import { cn } from "@/lib/utils";
import { useDialogLifecycle } from "@/hooks/useDialogLifecycle";

interface ModalProps {
  isOpen: boolean;
  onClose: () => void;
  title: string;
  description?: string;
  children: React.ReactNode;
  className?: string;
}

export function Modal({ isOpen, onClose, title, description, children, className }: ModalProps) {
  const dialogRef = useRef<HTMLDivElement>(null);
  const titleId = useId();
  useDialogLifecycle(isOpen, onClose, dialogRef);

  if (!isOpen) return null;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
      {/* Backdrop */}
      <div
        className="fixed inset-0 bg-navy-950/80 backdrop-blur-sm transition-opacity"
        onClick={onClose}
      />

      {/* Modal Dialog */}
      <div
        ref={dialogRef}
        data-dialog-surface
        tabIndex={-1}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        className={cn(
          "relative w-full max-w-lg max-h-[90vh] flex flex-col bg-navy-900 border border-navy-800 rounded-xl shadow-2xl p-6 overflow-hidden z-10 transition-all",
          className
        )}
      >
        <div className="flex items-start justify-between gap-2 pb-4 border-b border-navy-800 shrink-0">
          <div className="min-w-0 pr-2">
            <h2 id={titleId} className="text-lg font-semibold text-white break-words">{title}</h2>
            {description && <p className="text-xs text-slate-400 mt-1">{description}</p>}
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close modal"
            className="text-slate-400 hover:text-white min-h-[44px] min-w-[44px] flex items-center justify-center rounded-lg hover:bg-navy-850 transition-colors shrink-0"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <div data-dialog-body className="mt-4 flex-1 overflow-y-auto">{children}</div>
      </div>
    </div>
  );
}
