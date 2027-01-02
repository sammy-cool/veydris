import React from "react";
import { cn } from "@/lib/utils";

export interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: "primary" | "secondary" | "outline" | "ghost" | "danger";
  size?: "sm" | "md" | "lg";
  isLoading?: boolean;
}

export function getButtonClassName({
  variant = "primary",
  size = "md",
  className,
}: Pick<ButtonProps, "variant" | "size" | "className"> = {}): string {
  const baseStyles =
    "inline-flex items-center justify-center font-medium transition-all duration-150 focus:outline-none focus:ring-2 focus:ring-brand-500 focus:ring-offset-2 focus:ring-offset-navy-950 disabled:opacity-50 disabled:cursor-not-allowed select-none rounded-lg";

  const sizeStyles = {
    sm: "min-h-[44px] sm:min-h-0 sm:h-9 px-3 text-xs",
    md: "h-11 px-4 py-2 text-sm", // 44px min touch target
    lg: "h-12 px-6 text-base",
  };

  const variantStyles = {
    primary: "bg-brand-600 hover:bg-brand-500 text-white shadow-sm shadow-brand-500/20 active:bg-brand-700",
    secondary: "bg-navy-800 hover:bg-navy-700 text-slate-200 border border-navy-700",
    outline: "border border-navy-700 hover:bg-navy-850 text-slate-300 hover:text-white",
    ghost: "text-slate-400 hover:text-white hover:bg-navy-850",
    danger: "bg-red-600 hover:bg-red-500 text-white shadow-sm shadow-red-500/20 active:bg-red-700",
  };

  return cn(baseStyles, sizeStyles[size], variantStyles[variant], className);
}

export const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
  ({ className, variant = "primary", size = "md", isLoading, children, disabled, ...props }, ref) => {
    return (
      <button
        ref={ref}
        disabled={disabled || isLoading}
        aria-busy={isLoading || undefined}
        className={getButtonClassName({ variant, size, className })}
        {...props}
      >
        {isLoading && (
          <svg aria-hidden="true" className="motion-safe:animate-spin -ml-1 mr-2 h-4 w-4 text-current" fill="none" viewBox="0 0 24 24">
            <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4"></circle>
            <path
              className="opacity-75"
              fill="currentColor"
              d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"
            ></path>
          </svg>
        )}
        {children}
      </button>
    );
  }
);

Button.displayName = "Button";
