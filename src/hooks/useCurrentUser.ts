"use client";

import { useEffect, useState } from "react";
import { normalizeRbacRole, RbacRole } from "@/config/rbac";
import { BRAND } from "@/config/brand";

export interface CurrentUserSession {
  name: string;
  email: string;
  role: RbacRole;
  initials: string;
  workspaceId?: string;
  workspaceName?: string;
  plan?: string;
  loaded: boolean;
  verified?: boolean;
  publicRegistrationEnabled?: boolean;
}

function computeInitials(name: string, email: string): string {
  const source = name.trim() || email.split("@")[0] || "SA";
  const parts = source.split(/\s+/).filter(Boolean);
  if (parts.length > 1) {
    return `${parts[0][0]}${parts[1][0]}`.toUpperCase();
  }
  return parts[0].slice(0, 2).toUpperCase();
}

function readCachedSession(): CurrentUserSession | null {
  try {
    const stored = localStorage.getItem("veydris_user");
    if (!stored) return null;
    const parsed = JSON.parse(stored);
    if (!parsed || typeof parsed.email !== "string") return null;
    const name = typeof parsed.name === "string" && parsed.name.trim() ? parsed.name : parsed.email;
    const role = normalizeRbacRole(parsed.role);
    return {
      name,
      email: parsed.email,
      role,
      initials: computeInitials(name, parsed.email),
      workspaceId: typeof parsed.workspaceId === "string" ? parsed.workspaceId : undefined,
      workspaceName: typeof parsed.workspaceName === "string" ? parsed.workspaceName : undefined,
      plan: typeof parsed.plan === "string" ? parsed.plan : undefined,
      loaded: false,
    };
  } catch {
    return null;
  }
}

function clearCachedSession(): void {
  try {
    localStorage.removeItem("veydris_user");
  } catch {
    // Browser storage is optional; the server session remains authoritative.
  }
}

export function useCurrentUser(): CurrentUserSession {
  const defaultSession: CurrentUserSession = {
    name: "Security User",
    email: BRAND.defaultAdminEmail,
    role: "AUDITOR",
    initials: "SU",
    loaded: false,
  };
  const [user, setUser] = useState<CurrentUserSession>(defaultSession);

  useEffect(() => {
    let activeController: AbortController | null = null;

    const loadSession = () => {
      const cached = readCachedSession();
      if (cached) setUser(cached);
      else setUser((previous) => ({ ...previous, loaded: false, verified: false }));

      if (activeController) activeController.abort();
      activeController = new AbortController();
      const controller = activeController;
      fetch("/api/auth/session", { signal: controller.signal })
        .then(async (res) => {
          if (controller.signal.aborted) return { status: "aborted" as const };
          if (res.status === 401) {
            clearCachedSession();
            return { status: "unauthenticated" as const };
          }
          if (!res.ok) return { status: "transient_error" as const };
          const json = await res.json().catch(() => null);
          return { status: "ok" as const, data: json };
        })
        .then((result) => {
          if (controller.signal.aborted || result.status === "aborted") return;
          if (result.status === "transient_error") {
            setUser((prev) => ({ ...prev, loaded: true, verified: false }));
            return;
          }
          const data = result.status === "ok" ? result.data : null;
          if (!data?.authenticated || !data.user) {
            clearCachedSession();
            setUser({ ...defaultSession, loaded: true });
            return;
          }
          const role = normalizeRbacRole(data.user.role);
          const name = data.user.name || data.user.email;
          const email = data.user.email;
          const workspaceId = typeof data.user.workspaceId === "string" ? data.user.workspaceId : undefined;
          const workspaceName = typeof data.user.workspaceName === "string" ? data.user.workspaceName : undefined;
          const plan = typeof data.user.plan === "string" ? data.user.plan : undefined;
          setUser({
            name,
            email,
            role,
            initials: computeInitials(name, email),
            workspaceId,
            workspaceName,
            plan,
            loaded: true,
            verified: true,
            publicRegistrationEnabled: Boolean(data.publicRegistrationEnabled),
          });
          try {
            localStorage.setItem(
              "veydris_user",
              JSON.stringify({ email, name, role, workspaceId, workspaceName, plan })
            );
            localStorage.setItem("veydris_last_email", email);
            localStorage.setItem("veydris_last_name", name);
          } catch {
            // Disabled or full storage must not hide an authenticated user's controls.
          }
        })
        .catch((err) => {
          if (controller.signal.aborted) return;
          if (err instanceof Error && err.name === "AbortError") return;
          setUser((prev) => ({ ...prev, loaded: true, verified: false }));
        });
    };

    loadSession();
    const handleRefresh = () => loadSession();
    window.addEventListener("veydris:session-updated", handleRefresh);
    return () => {
      window.removeEventListener("veydris:session-updated", handleRefresh);
      if (activeController) activeController.abort();
    };
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  return user;
}
