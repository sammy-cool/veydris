import type { Metadata } from "next";
import React from "react";
import { BRAND } from "@/config/brand";

export const metadata: Metadata = {
  title: `Create Workspace | ${BRAND.name}`,
  alternates: { canonical: "/register" },
  robots: { index: false, follow: false },
};

export default function RegisterLayout({ children }: { children: React.ReactNode }) {
  return children;
}
