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
      try {
        const stored = localStorage.getItem("veydris_user");
        if (stored) {
          const parsed = JSON.parse(stored);
          if (parsed && typeof parsed.email === "string") {
            const name = typeof parsed.name === "string" && parsed.name.trim() ? parsed.name : parsed.email;
            const role = normalizeRbacRole(parsed.role);
            setUser({
              name,
              email: parsed.email,
              role,
              initials: computeInitials(name, parsed.email),
              workspaceId: typeof parsed.workspaceId === "string" ? parsed.workspaceId : undefined,
              workspaceName: typeof parsed.workspaceName === "string" ? parsed.workspaceName : undefined,
              plan: typeof parsed.plan === "string" ? parsed.plan : undefined,
              loaded: false,
            });
          }
        }
      } catch {
        // Ignore corrupt localStorage cache; live session fetch below overwrites
      }

      if (activeController) activeController.abort();
      activeController = new AbortController();
      fetch("/api/auth/session", { signal: activeController.signal })
        .then(async (res) => {
          if (res.status === 401) {
            localStorage.removeItem("veydris_user");
            return { authenticated: false };
          }
          return res.ok ? res.json().catch(() => null) : null;
        })
        .then((data) => {
          if (data?.authenticated && data.user) {
            const role = normalizeRbacRole(data.user.role);
            const name = data.user.name || data.user.email;
            const email = data.user.email;
            const workspaceId = typeof data.user.workspaceId === "string" ? data.user.workspaceId : undefined;
            const workspaceName = typeof data.user.workspaceName === "string" ? data.user.workspaceName : undefined;
            const plan = typeof data.user.plan === "string" ? data.user.plan : undefined;
            localStorage.setItem(
              "veydris_user",
              JSON.stringify({ email, name, role, workspaceId, workspaceName, plan })
            );
            localStorage.setItem("veydris_last_email", email);
            localStorage.setItem("veydris_last_name", name);
            setUser({
              name,
              email,
              role,
              initials: computeInitials(name, email),
              workspaceId,
              workspaceName,
              plan,
              loaded: true,
              publicRegistrationEnabled: Boolean(data.publicRegistrationEnabled),
            });
          } else {
            localStorage.removeItem("veydris_user");
            setUser({ ...defaultSession, loaded: true });
          }
        })
        .catch((err) => {
          if (err instanceof Error && err.name === "AbortError") return;
          setUser((prev) => ({ ...prev, loaded: true }));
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
