import { vi } from "vitest";

// Keep the document in JSDOM while observing the browser navigation boundary.
// The caller restores globals in afterEach.
export function observeNavigation() {
  const assign = vi.fn();
  const { origin, search, pathname, href } = window.location;
  const location = { origin, search, pathname, href, assign };
  vi.stubGlobal("window", new Proxy(window, {
    get(target, key) {
      return key === "location" ? location : Reflect.get(target, key, target);
    },
  }));
  return assign;
}
