// @vitest-environment jsdom
import { afterEach, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { renderToStaticMarkup } from "react-dom/server";
import type { ReactNode } from "react";
import AppError from "@/app/error";
import DashboardError from "@/app/dashboard/error";
import GlobalError from "@/app/global-error";
import Loading from "@/app/dashboard/loading";
import RootLayout from "@/app/layout";
import * as login from "@/app/login/layout";
import * as register from "@/app/register/layout";
import * as reset from "@/app/reset-password/layout";
import * as workspace from "@/app/dashboard/layout";
import { WidgetErrorBoundary } from "@/components/ui/WidgetErrorBoundary";

vi.mock("@/components/layout/DashboardShell", () => ({
  DashboardShell: ({ children }: { children: ReactNode }) => <main>{children}</main>,
}));
afterEach(() => { cleanup(); vi.restoreAllMocks(); vi.unstubAllEnvs(); });

it.each([["App", AppError], ["Dashboard", DashboardError], ["Root", GlobalError]] as const)("redacts a failed %s view, accepts a numeric reference and retries on demand", (_, View) => {
  const log = vi.spyOn(console, "error").mockImplementation(() => {});
  const resetView = vi.fn();
  const error = Object.assign(new Error("private-account-name"), { digest: "private-account-name" });
  const element = <View error={error} reset={resetView} />;
  const root = View === GlobalError ? document.implementation.createHTMLDocument() : document;
  const view = render(element, View === GlobalError ? { container: root } : {});
  expect(root.body.textContent).not.toContain("private-account-name");
  expect(root.body.textContent).not.toContain("Reference:");
  expect(log.mock.calls.flat().join(" ")).not.toContain("private-account-name");
  view.rerender(<View error={Object.assign(new Error("private"), { digest: "12345" })} reset={resetView} />);
  expect(root.body.textContent).toContain("Reference: 12345");
  expect(resetView).not.toHaveBeenCalled();
  act(() => root.querySelector("button")!.click());
  expect(resetView).toHaveBeenCalledTimes(1);
});

it("announces a pending workspace without offering stale actions", () => {
  render(<Loading />);
  expect(screen.getByRole("status", { name: "Loading dashboard" })).toBeTruthy();
  expect(screen.queryByRole("button")).toBeNull();
});

it.each([login, register, reset, workspace])("keeps private pages out of indexing and preserves form content", layout => {
  const Layout = layout.default;
  expect(layout.metadata.robots).toMatchObject({ index: false, follow: false });
  render(<Layout><button>Continue</button></Layout>);
  expect(screen.getAllByRole("button", { name: "Continue" })).toHaveLength(1);
});

it("renders the server document without injecting telemetry on opt-out", () => {
  vi.stubEnv("NEXT_PUBLIC_SENTINEL_ENABLED", "false");
  const html = renderToStaticMarkup(<RootLayout><main>Account</main></RootLayout>);
  expect(html).toContain('lang="en"');
  expect(html).toContain("<main>Account</main>");
  expect(html).not.toContain("sentinel-sdk");
});

it.each([undefined, "Latency chart"])("isolates %s crashes and retries only the affected widget", title => {
  vi.spyOn(console, "error").mockImplementation(() => {});
  let available = false;
  function Chart() {
    if (!available) throw new Error("private chart data");
    return <div>Latency recovered</div>;
  }
  render(<><input aria-label="Draft" defaultValue="checkout" /><WidgetErrorBoundary title={title}><Chart /></WidgetErrorBoundary></>);
  const draft = screen.getByLabelText("Draft");
  expect(screen.getByRole("alert").textContent).toContain(title || "Visualization unavailable");
  expect(document.body.textContent).not.toContain("private chart data");
  available = true;
  fireEvent.click(screen.getByRole("button"));
  expect(screen.getByText("Latency recovered")).toBeTruthy();
  expect(screen.getByLabelText("Draft")).toBe(draft);
  expect(screen.queryByRole("alert")).toBeNull();
});
