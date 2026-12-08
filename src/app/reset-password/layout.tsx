import type { Metadata } from "next";
import React from "react";
import { BRAND } from "@/config/brand";

export const metadata: Metadata = {
  title: `Account Recovery | ${BRAND.name}`,
  alternates: { canonical: "/reset-password" },
  robots: { index: false, follow: false },
};

export default function ResetPasswordLayout({ children }: { children: React.ReactNode }) {
  return children;
}
