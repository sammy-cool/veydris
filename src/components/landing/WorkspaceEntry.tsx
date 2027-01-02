"use client";

import { useEffect, useState } from "react";
import Link from "next/link";

export function WorkspaceEntry() {
  const [session, setSession] = useState<{ authenticated: boolean; publicRegistrationEnabled: boolean }>();
  useEffect(() => {
    const controller = new AbortController();
    fetch("/api/auth/session?bootstrap=1", { cache: "no-store", signal: controller.signal })
      .then(async response => response.ok ? response.json() : null)
      .then(result => { if (!controller.signal.aborted && result) setSession(result); })
      .catch(() => { /* Sign-in remains available when the session service is unavailable. */ });
    return () => controller.abort();
  }, []);

  let href = "/login";
  let label = "Sign in";
  if (session?.authenticated) {
    href = "/dashboard";
    label = "Open workspace";
  } else if (session?.publicRegistrationEnabled) {
    href = "/register";
    label = "Get started free";
  }

  return <Link href={href} prefetch={false}
    className="inline-flex min-h-11 items-center rounded bg-editorial-cobalt px-5 py-3 font-semibold text-white hover:bg-blue-800 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-editorial-cobalt">
    {label}
  </Link>;
}
