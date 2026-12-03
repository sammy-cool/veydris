"use client";

import { useEffect, useState } from "react";
import { normalizeRbacRole, RbacRole } from "@/config/rbac";
import { BRAND } from "@/config/brand";

export interface CurrentUserSession {
  name: string;
  email: string;
  role: RbacRole;
  initials: string;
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
  const [user, setUser] = useState<CurrentUserSession>({
    name: "Security User",
    email: BRAND.defaultAdminEmail,
    role: "AUDITOR",
    initials: "SU",
    loaded: false,
  });

  useEffect(() => {
    // Seed immediately from localStorage for zero-flicker paint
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
            loaded: false,
          });
        }
      }
    } catch {
      // Ignore corrupt localStorage cache; live session fetch below overwrites
    }

    const controller = new AbortController();
    fetch("/api/auth/session", { signal: controller.signal })
      .then(async (res) => {
        if (res.status === 401) {
          localStorage.removeItem("veydris_user");
          return null;
        }
        return res.ok ? res.json() : null;
      })
      .then((data) => {
        if (data?.authenticated && data.user) {
          const role = normalizeRbacRole(data.user.role);
          const name = data.user.name || data.user.email;
          const email = data.user.email;
          localStorage.setItem(
            "veydris_user",
            JSON.stringify({ email, name, role })
          );
          setUser({
            name,
            email,
            role,
            initials: computeInitials(name, email),
            loaded: true,
            publicRegistrationEnabled: Boolean(data.publicRegistrationEnabled),
          });
        } else {
          setUser((prev) => ({ ...prev, loaded: true }));
        }
      })
      .catch((err) => {
        if (err instanceof Error && err.name === "AbortError") return;
        setUser((prev) => ({ ...prev, loaded: true }));
      });

    return () => controller.abort();
  }, []);

  return user;
}
