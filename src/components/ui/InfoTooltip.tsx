"use client";

import React, { useEffect, useId, useRef, useState } from "react";
import { Info, X } from "lucide-react";
import { SECURITY_GLOSSARY, SecurityGlossaryKey } from "@/config/glossary";

interface InfoTooltipProps {
  glossaryKey?: SecurityGlossaryKey;
  term?: string;
  description?: string;
  whyItMatters?: string;
  className?: string;
}

/**
 * Accessible interactive (i) info tooltip component.
 * Supports click/tap, hover/focus, Escape key close, and responsive bottom-sheet placement
 * on small mobile screens so 320px viewports never suffer horizontal overflow.
 */
export function InfoTooltip({
  glossaryKey,
  term,
  description,
  whyItMatters,
  className = "",
}: InfoTooltipProps) {
  const entry = glossaryKey ? SECURITY_GLOSSARY[glossaryKey] : undefined;
  const resolvedTerm = term || entry?.term || "Feature Info";
  const resolvedDesc = description || entry?.shortDesc || "";
  const resolvedWhy = whyItMatters || entry?.whyItMatters;

  const [open, setOpen] = useState(false);
  const containerRef = useRef<HTMLSpanElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const tooltipId = useId();

  useEffect(() => {
    if (!open) return;
    const handlePointerDown = (e: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setOpen(false);
        triggerRef.current?.focus();
      }
    };
    document.addEventListener("mousedown", handlePointerDown);
    window.addEventListener("keydown", handleKeyDown);
    return () => {
      document.removeEventListener("mousedown", handlePointerDown);
      window.removeEventListener("keydown", handleKeyDown);
    };
  }, [open]);

  if (!resolvedDesc) return null;

  return (
    <span
      ref={containerRef}
      onBlur={(event) => {
        if (!event.currentTarget.contains(event.relatedTarget)) setOpen(false);
      }}
      className={`relative inline-flex items-center align-middle ${className}`}
    >
      <button
        ref={triggerRef}
        type="button"
        onClick={(e) => {
          e.preventDefault();
          e.stopPropagation();
          setOpen((prev) => !prev);
        }}
        aria-label={`What is ${resolvedTerm}?`}
        aria-expanded={open}
        aria-controls={open ? tooltipId : undefined}
        title={`${resolvedTerm}: ${resolvedDesc}`}
        className="inline-flex items-center justify-center min-w-[28px] min-h-[28px] sm:min-w-[24px] sm:min-h-[24px] -m-1 p-1 rounded-full text-slate-400 hover:text-brand-300 hover:bg-brand-500/15 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-400 transition-colors shrink-0"
      >
        <Info className="w-3.5 h-3.5" aria-hidden="true" />
      </button>

      {open && (
        <span
          id={tooltipId}
          role="dialog"
          aria-label={resolvedTerm}
          onClick={(e) => e.stopPropagation()}
          className="fixed inset-x-3 bottom-3 sm:absolute sm:inset-x-auto sm:bottom-auto sm:left-0 sm:top-full sm:mt-2 z-50 sm:w-72 rounded-xl bg-navy-900 border border-brand-500/40 shadow-2xl p-3 text-left space-y-1.5 text-xs normal-case tracking-normal font-normal text-slate-200"
        >
          <span className="flex items-start justify-between gap-2">
            <span className="font-semibold text-white leading-snug">{resolvedTerm}</span>
            <button
              type="button"
              onClick={() => {
                setOpen(false);
                triggerRef.current?.focus();
              }}
              aria-label={`Close ${resolvedTerm} info`}
              className="text-slate-400 hover:text-white min-w-[32px] min-h-[32px] -m-1 inline-flex items-center justify-center rounded shrink-0"
            >
              <X className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          </span>
          <span className="block text-[11px] text-slate-300 leading-relaxed">
            {resolvedDesc}
          </span>
          {resolvedWhy && (
            <span className="block text-[11px] text-brand-300 leading-relaxed border-t border-navy-800 pt-1.5">
              <strong className="text-brand-200">Why it matters:</strong> {resolvedWhy}
            </span>
          )}
        </span>
      )}
    </span>
  );
}
