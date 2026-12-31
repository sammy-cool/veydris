import Link from "next/link";
import type { ReactNode } from "react";
import { ArrowRight } from "lucide-react";
import { BRAND } from "@/config/brand";
import { BrandLogo } from "@/components/ui/BrandLogo";
import { Button } from "@/components/ui/Button";

export const authInputClassName =
  "w-full min-h-11 rounded-lg border border-slate-500 bg-navy-950 pl-9 pr-3 text-base text-white placeholder-slate-400 focus:border-brand-300";

export function AuthHomeLink() {
  return (
    <Link href="/" aria-label={`${BRAND.name} home`} className="inline-flex min-h-11 items-center">
      <BrandLogo size="sm" />
    </Link>
  );
}

export function AuthSubmitButton({ children, isLoading }: Readonly<{ children: ReactNode; isLoading: boolean }>) {
  return (
    <Button type="submit" isLoading={isLoading} aria-busy={isLoading}
      className="h-auto min-h-11 w-full bg-brand-800 hover:bg-brand-900 active:bg-brand-900">
      {children}
      <ArrowRight aria-hidden="true" className="ml-2 h-4 w-4 shrink-0" />
    </Button>
  );
}
