import type { Metadata } from "next";
import React from "react";
import { BRAND } from "@/config/brand";

export const metadata: Metadata = {
  title: `Sign In | ${BRAND.name}`,
  alternates: { canonical: "/login" },
  robots: { index: false, follow: false },
};

export default function LoginLayout({ children }: { children: React.ReactNode }) {
  return children;
}
