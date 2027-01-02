import type { Config } from "tailwindcss";
import { EDITORIAL_COLORS } from "./src/config/brand";

const config: Config = {
  content: [
    "./src/pages/**/*.{js,ts,jsx,tsx,mdx}",
    "./src/components/**/*.{js,ts,jsx,tsx,mdx}",
    "./src/app/**/*.{js,ts,jsx,tsx,mdx}",
  ],
  theme: {
    extend: {
      colors: {
        editorial: EDITORIAL_COLORS,
        navy: {
          950: "#0b0f19",
          900: "#0f172a",
          850: "#131d31",
          800: "#1e293b",
          750: "#283548",
          700: "#334155",
          600: "#475569",
          500: "#64748b",
          400: "#94a3b8",
          300: "#cbd5e1",
        },
        brand: {
          50: "#eff6ff",
          100: "#dbeafe",
          200: "#bfdbfe",
          300: "#93c5fd",
          400: "#60a5fa",
          500: "#3b82f6",
          600: "#2563eb",
          700: "#1d4ed8",
          800: "#1e40af",
          900: "#1e3a8a",
          950: "#172554",
        },
        severity: {
          critical: "#ef4444",
          high: "#f97316",
          medium: "#eab308",
          low: "#06b6d4",
          info: "#64748b",
          healthy: "#10b981",
        },
      },
    },
  },
  plugins: [],
};

export default config;
