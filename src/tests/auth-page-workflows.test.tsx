// @vitest-environment jsdom

import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import LoginPage from "@/app/login/page";
import RegisterPage from "@/app/register/page";
import ResetPasswordPage from "@/app/reset-password/page";

vi.mock("next/navigation", () => ({
  useSearchParams: () => new URLSearchParams(window.location.search),
}));

const request = vi.fn<(url: string, options?: RequestInit) => Promise<Response>>();
const email = "owner@example.test";
const password = "Fixture passphrase 2026";
const token = "recovery-fixture";
const resetInfo = { valid: true, email, name: "Workspace Owner", role: "ADMIN", purpose: "RESET" };

function setField(label: string | RegExp, value: string) {
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
}

function postCalls() {
  return request.mock.calls.filter(([, options]) => options?.method === "POST")
    .map(([url, options]) => ({ url, body: JSON.parse(String(options?.body)) }));
}

function inputValue(label: string | RegExp) {
  return (screen.getByLabelText(label) as HTMLInputElement).value;
}

beforeEach(() => {
  localStorage.clear();
  history.replaceState(null, "", "/");
  request.mockReset();
  vi.stubGlobal("fetch", request);
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("sign-in and workspace registration", () => {
  it("prefills only a remembered email and clears it when switching accounts", async () => {
    request.mockResolvedValueOnce(Response.json({ setupRequired: false, publicRegistrationEnabled: false }));
    localStorage.setItem("veydris_last_email", email);
    render(<LoginPage />);

    await waitFor(() => expect(screen.queryByText("Create free workspace")).toBeNull());
    expect(inputValue("Work Email Address")).toBe(email);
    expect(inputValue("Password")).toBe("");
    fireEvent.click(screen.getByRole("button", { name: "Switch account" }));
    expect(inputValue("Work Email Address")).toBe("");
    expect(localStorage.getItem("veydris_last_email")).toBeNull();
    expect(postCalls()).toEqual([]);
  });

  it("keeps a second-factor error recoverable and clears the submitted code when returning to credentials", async () => {
    request
      .mockResolvedValueOnce(Response.json({ setupRequired: false, publicRegistrationEnabled: true }))
      .mockResolvedValueOnce(Response.json({ requires2fa: true }))
      .mockResolvedValueOnce(Response.json({ error: "The supplied code was rejected." }, { status: 401 }))
      .mockResolvedValueOnce(Response.json({ requires2fa: true }));
    render(<LoginPage />);
    setField("Work Email Address", email);
    setField("Password", password);
    fireEvent.click(screen.getByRole("button", { name: "Sign In to Dashboard" }));
    await screen.findByRole("heading", { name: "Two-Factor Verification" });
    setField(/Authenticator Code or Backup Recovery Code/, " 123456 ");
    fireEvent.click(screen.getByRole("button", { name: "Verify & Enter Console" }));
    expect((await screen.findByRole("alert")).textContent).toBe("The supplied code was rejected.");
    fireEvent.click(screen.getByRole("button", { name: /Use a different account/ }));
    expect(screen.queryByRole("alert")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Sign In to Dashboard" }));
    await screen.findByRole("heading", { name: "Two-Factor Verification" });

    expect(inputValue(/Authenticator Code or Backup Recovery Code/)).toBe("");
    expect(postCalls()).toEqual([
      { url: "/api/auth/session", body: { email, password } },
      { url: "/api/auth/session", body: { email, password, totpCode: "123456" } },
      { url: "/api/auth/session", body: { email, password } },
    ]);
    expect(localStorage.getItem("veydris_user")).toBeNull();
  });

  it("uses the deployment bootstrap response to remove public registration controls", async () => {
    request.mockResolvedValueOnce(Response.json({ setupRequired: false, publicRegistrationEnabled: false }));
    render(<RegisterPage />);

    expect(await screen.findByText("Invite-Only Workspace Perimeter")).toBeTruthy();
    expect(screen.queryByLabelText("Work Email Address")).toBeNull();
    expect(screen.queryByRole("button", { name: "Create Free Workspace" })).toBeNull();
    expect(postCalls()).toEqual([]);
  });

  it("permits first-run setup when public registration is closed and preserves details on server rejection", async () => {
    localStorage.setItem("veydris_last_name", "Previous Profile");
    localStorage.setItem("veydris_last_email", "previous@example.test");
    request
      .mockResolvedValueOnce(Response.json({ setupRequired: true, publicRegistrationEnabled: false }))
      .mockResolvedValueOnce(Response.json({ error: "The workspace name is already in use." }, { status: 409 }));
    render(<RegisterPage />);
    const submit = await screen.findByRole("button", { name: "Launch First Security Workspace" });
    expect(inputValue("Your Full Name")).toBe("Previous Profile");
    fireEvent.click(screen.getByRole("button", { name: "Use new email" }));
    expect(inputValue("Your Full Name")).toBe("");
    expect(localStorage.getItem("veydris_last_email")).toBeNull();

    setField("Your Full Name", "  Workspace Owner  ");
    setField("Work Email Address", email);
    setField(/Workspace or Company Name/, "  Staging Team  ");
    setField("Choose Master Password", password);
    fireEvent.click(submit);
    expect((await screen.findByRole("alert")).textContent).toBe("The workspace name is already in use.");
    expect(inputValue("Work Email Address")).toBe(email);
    expect(postCalls()).toEqual([{
      url: "/api/auth/session",
      body: { action: "register", email, password, name: "Workspace Owner", workspaceName: "Staging Team" },
    }]);
    expect(localStorage.getItem("veydris_user")).toBeNull();
  });
});

describe("account recovery", () => {
  it("guides the user back to sign-in when a recovery link lacks a token", async () => {
    render(<ResetPasswordPage />);
    expect((await screen.findByRole("alert")).textContent).toContain("Missing recovery token");
    expect(screen.getByRole("link", { name: /Return to Sign In/ }).getAttribute("href")).toBe("/login");
    expect(screen.queryByLabelText("New Master Password")).toBeNull();
    expect(request).not.toHaveBeenCalled();
  });

  it("validates matching passwords, then clears cached sessions when the service requires a fresh sign-in", async () => {
    history.replaceState(null, "", `/reset-password?token=${token}`);
    localStorage.setItem("veydris_user", JSON.stringify({ email }));
    request
      .mockResolvedValueOnce(Response.json(resetInfo))
      .mockResolvedValueOnce(Response.json({ success: true, requiresLogin: true, email }));
    render(<ResetPasswordPage />);
    await screen.findByText(email);
    setField("New Master Password", password);
    setField("Confirm Password", "Another passphrase");
    fireEvent.click(screen.getByRole("button", { name: "Update password" }));
    expect((await screen.findByRole("alert")).textContent).toBe("Passwords do not match.");
    expect(postCalls()).toEqual([]);

    setField("Confirm Password", password);
    fireEvent.click(screen.getByRole("button", { name: "Update password" }));
    expect(await screen.findByRole("heading", { name: "Password updated" })).toBeTruthy();
    expect(screen.getByRole("link", { name: "Continue to sign in" }).getAttribute("href")).toBe("/login");
    expect(localStorage.getItem("veydris_user")).toBeNull();
    expect(localStorage.getItem("veydris_last_email")).toBe(email);
    expect(postCalls()).toEqual([{ url: "/api/auth/recovery", body: { token, password } }]);
  });

  it("clears the previous verified account and form immediately when the recovery link changes", async () => {
    const nextLink = Promise.withResolvers<Response>();
    history.replaceState(null, "", `/reset-password?token=${token}`);
    request.mockResolvedValueOnce(Response.json(resetInfo)).mockReturnValueOnce(nextLink.promise);
    const view = render(<ResetPasswordPage />);
    await screen.findByText(email);
    setField("New Master Password", password);

    history.replaceState(null, "", "/reset-password?token=expired-fixture");
    view.rerender(<ResetPasswordPage />);
    expect(screen.queryByText(email)).toBeNull();
    expect(screen.queryByLabelText("New Master Password")).toBeNull();
    await act(async () => nextLink.resolve(Response.json({ error: "This recovery link has expired." }, { status: 400 })));
    expect((await screen.findByRole("alert")).textContent).toBe("This recovery link has expired.");
    expect(screen.queryByRole("button", { name: "Update password" })).toBeNull();
    expect(postCalls()).toEqual([]);
  });

  it("does not apply a late completion to the next recovery link", async () => {
    const previousSubmission = Promise.withResolvers<Response>();
    history.replaceState(null, "", `/reset-password?token=${token}`);
    request.mockResolvedValueOnce(Response.json(resetInfo)).mockReturnValueOnce(previousSubmission.promise)
      .mockResolvedValueOnce(Response.json({ ...resetInfo, email: "new@example.test" }));
    const view = render(<ResetPasswordPage />);
    await screen.findByText(email);
    setField("New Master Password", password);
    setField("Confirm Password", password);
    fireEvent.click(screen.getByRole("button", { name: "Update password" }));
    await waitFor(() => expect(postCalls()).toHaveLength(1));
    const signal = request.mock.calls[1][1]?.signal;

    history.replaceState(null, "", "/reset-password?token=next-fixture");
    view.rerender(<ResetPasswordPage />);
    await screen.findByText("new@example.test");
    expect(signal?.aborted).toBe(true);
    await act(async () => previousSubmission.resolve(Response.json({ success: true, requiresLogin: true, email })));
    expect(screen.queryByRole("heading", { name: "Password updated" })).toBeNull();
    expect(inputValue("New Master Password")).toBe("");
    expect(localStorage.getItem("veydris_last_email")).toBeNull();
  });
});

describe("sign-in response recovery", () => {
  it("surfaces a successful HTTP response with no confirmed session and allows retry", async () => {
    request.mockResolvedValueOnce(Response.json({ publicRegistrationEnabled: false }))
      .mockResolvedValueOnce(Response.json({ ok: true }))
      .mockResolvedValueOnce(Response.json({ requires2fa: true }));
    render(<LoginPage />);
    setField("Work Email Address", email);
    setField("Password", password);
    const submit = screen.getByRole("button", { name: "Sign In to Dashboard" });
    fireEvent.click(submit);
    expect((await screen.findByRole("alert")).textContent).toBe("Authentication response did not confirm a session. Please try again.");
    expect(localStorage.getItem("veydris_user")).toBeNull();
    fireEvent.click(submit);
    expect(await screen.findByRole("heading", { name: "Two-Factor Verification" })).toBeTruthy();
    expect(postCalls()).toHaveLength(2);
  });

  it("keeps the form available when the gateway rejects without an Error object", async () => {
    request.mockResolvedValueOnce(Response.json({ publicRegistrationEnabled: false }))
      .mockRejectedValueOnce(null);
    render(<LoginPage />);
    setField("Work Email Address", email);
    setField("Password", password);
    fireEvent.click(screen.getByRole("button", { name: "Sign In to Dashboard" }));
    expect((await screen.findByRole("alert")).textContent).toBe("Failed to connect to authentication gateway.");
    expect(inputValue("Work Email Address")).toBe(email);
    expect(localStorage.getItem("veydris_user")).toBeNull();
  });

  it("shows setup guidance when the instance needs its first workspace", async () => {
    request.mockResolvedValueOnce(Response.json({ setupRequired: true, publicRegistrationEnabled: false }));
    render(<LoginPage />);
    expect(await screen.findByText("First-Run Setup Required")).toBeTruthy();
    expect(screen.getByRole("link", { name: "First-run setup" }).getAttribute("href")).toBe("/register");
    expect(postCalls()).toEqual([]);
  });
});

it("does not read a completed bootstrap body after leaving Login", async () => {
  const pending = Promise.withResolvers<Response>();
  request.mockReturnValueOnce(pending.promise);
  const view = render(<LoginPage />);
  const signal = request.mock.calls[0][1]?.signal;
  const response = Response.json({ setupRequired: true });
  const decode = vi.spyOn(response, "json");
  view.unmount();
  await act(() => pending.resolve(response));
  expect(signal?.aborted).toBe(true);
  expect(decode).not.toHaveBeenCalled();
});

it("ignores setup flags in an unsuccessful bootstrap response", async () => {
  request.mockResolvedValueOnce(Response.json({ setupRequired: true }, { status: 503 }));
  render(<LoginPage />);
  await act(async () => {});
  expect(screen.queryByText("First-Run Setup Required")).toBeNull();
  expect(screen.getByRole("button", { name: "Sign In to Dashboard" })).toBeTruthy();
});

it("reports a missing email on direct submission before calling the session route", async () => {
  request.mockResolvedValueOnce(Response.json({ setupRequired: false }));
  render(<LoginPage />);
  const submit = screen.getByRole("button", { name: "Sign In to Dashboard" });
  fireEvent.submit(submit.closest("form")!);
  expect((await screen.findByRole("alert")).textContent).toBe("Please enter a valid email address.");
  expect(postCalls()).toEqual([]);
});
