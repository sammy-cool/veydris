"use client";

import React from "react";
import { AlertTriangle, RotateCcw } from "lucide-react";

interface WidgetErrorBoundaryProps {
  children: React.ReactNode;
  title?: string;
}

interface WidgetErrorBoundaryState {
  hasError: boolean;
}

/**
 * Isolates complex data visualizations, canvases, and charts so a rendering fault
 * never crashes the surrounding security console page.
 */
export class WidgetErrorBoundary extends React.Component<
  WidgetErrorBoundaryProps,
  WidgetErrorBoundaryState
> {
  public state: WidgetErrorBoundaryState = { hasError: false };

  public static getDerivedStateFromError(): WidgetErrorBoundaryState {
    return { hasError: true };
  }

  private handleReset = () => {
    this.setState({ hasError: false });
  };

  public render() {
    if (this.state.hasError) {
      return (
        <div
          role="alert"
          className="p-4 rounded-xl bg-navy-900 border border-amber-500/30 text-xs text-slate-300 flex flex-wrap items-center justify-between gap-3"
        >
          <div className="flex items-center gap-2 min-w-0">
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
            <span>
              {this.props.title ? `${this.props.title} failed to render.` : "Visualization unavailable."}
            </span>
          </div>
          <button
            type="button"
            onClick={this.handleReset}
            className="min-h-[44px] sm:min-h-[36px] px-3 py-1.5 rounded-lg bg-navy-950 border border-navy-700 text-xs font-semibold text-white hover:bg-navy-800 inline-flex items-center gap-1.5"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            <span>Retry</span>
          </button>
        </div>
      );
    }

    return this.props.children;
  }
}
