// @vitest-environment jsdom

import { observeNavigation } from "./fixtures/observe-navigation";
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

it("waits for registration availability and keeps the form closed on a failed bootstrap", async () => {
  const response = Promise.withResolvers<Response>();
  request.mockReturnValueOnce(response.promise);
  render(<RegisterPage />);
  expect(screen.queryByLabelText("Work Email Address")).toBeNull();
  await act(() => response.resolve(Response.json({ setupRequired: true, publicRegistrationEnabled: true }, { status: 503 })));
  expect((await screen.findByRole("alert")).textContent).toBe("Registration status is unavailable. Reload the page to try again.");
  expect(screen.queryByLabelText("Work Email Address")).toBeNull();
  expect(postCalls()).toEqual([]);
});

it("does not decode registration configuration after leaving the page", async () => {
  const pending = Promise.withResolvers<Response>();
  request.mockReturnValueOnce(pending.promise);
  const view = render(<RegisterPage />);
  const signal = request.mock.calls[0][1]?.signal;
  const response = Response.json({ setupRequired: true, publicRegistrationEnabled: false });
  const decode = vi.spyOn(response, "json");
  view.unmount();
  await act(() => pending.resolve(response));
  expect(signal?.aborted).toBe(true);
  expect(decode).not.toHaveBeenCalled();
});

it.each([
  ["", email, password, "Please enter your name."],
  ["Fixture Owner", "invalid-email", password, "Please enter a valid work email address."],
  ["Fixture Owner", email, "short", "Password must be at least 8 characters long."],
])("keeps invalid registration inputs out of the session request", async (name, workEmail, draftPassword, message) => {
  request.mockResolvedValueOnce(Response.json({ setupRequired: false, publicRegistrationEnabled: true }));
  render(<RegisterPage />);
  const submit = await screen.findByRole("button", { name: "Create Free Workspace" });
  setField("Your Full Name", name);
  setField("Work Email Address", workEmail);
  setField("Choose Master Password", draftPassword);
  fireEvent.submit(submit.closest("form")!);
  expect((await screen.findByRole("alert")).textContent).toBe(message);
  expect(postCalls()).toEqual([]);
});

it("recovers from a gateway rejection with no Error object", async () => {
  request.mockResolvedValueOnce(Response.json({ setupRequired: false, publicRegistrationEnabled: true })).mockRejectedValueOnce(null);
  render(<RegisterPage />);
  const submit = await screen.findByRole("button", { name: "Create Free Workspace" });
  setField("Your Full Name", "Fixture Owner");
  setField("Work Email Address", email);
  setField("Choose Master Password", password);
  fireEvent.click(submit);
  expect((await screen.findByRole("alert")).textContent).toBe("Failed to connect to registration service.");
  expect(inputValue("Work Email Address")).toBe(email);
});

function submitLogin() {
  const view = render(<LoginPage />);
  setField("Work Email Address", email);
  setField("Password", password);
  const form = screen.getByRole("button", { name: "Sign In to Dashboard" }).closest("form")!;
  fireEvent.submit(form);
  return { form, unmount: view.unmount };
}

it("submits a pending login only once", async () => {
  const pending = Promise.withResolvers<Response>();
  request.mockResolvedValueOnce(Response.json({})).mockReturnValueOnce(pending.promise);
  const { form } = submitLogin();
  fireEvent.submit(form);
  expect(postCalls()).toHaveLength(1);
  await act(() => pending.resolve(Response.json({ requires2fa: true })));
  expect(screen.getByRole("heading", { name: "Two-Factor Verification" })).toBeTruthy();
});

it("cancels sign-in before decoding a late response", async () => {
  const pending = Promise.withResolvers<Response>();
  request.mockResolvedValueOnce(Response.json({})).mockReturnValueOnce(pending.promise);
  const { unmount } = submitLogin();
  const response = Response.json({ user: { email } });
  const decode = vi.spyOn(response, "json");
  unmount();
  await act(() => pending.resolve(response));
  expect(request.mock.calls[1][1]?.signal?.aborted).toBe(true);
  expect(decode).not.toHaveBeenCalled();
  expect(localStorage.getItem("veydris_user")).toBeNull();
});

it("discards session data decoded after leaving Login", async () => {
  const pending = Promise.withResolvers<unknown>();
  const response = Response.json(null);
  const decode = vi.spyOn(response, "json").mockReturnValue(pending.promise);
  request.mockResolvedValueOnce(Response.json({})).mockResolvedValueOnce(response);
  const { unmount } = submitLogin();
  await waitFor(() => expect(decode).toHaveBeenCalledOnce());
  unmount();
  await act(() => pending.resolve({ user: { email, name: "Previous Session" } }));
  expect(localStorage.getItem("veydris_user")).toBeNull();
  expect(localStorage.getItem("veydris_last_email")).toBeNull();
});

it("switches away from a remembered account even when storage deletion is denied", async () => {
  localStorage.setItem("veydris_last_email", email);
  request.mockResolvedValueOnce(Response.json({ setupRequired: false, publicRegistrationEnabled: false }));
  const remove = vi.spyOn(Storage.prototype, "removeItem").mockImplementation(() => { throw new Error("Denied"); });
  try {
    render(<LoginPage />);
    fireEvent.click(await screen.findByRole("button", { name: "Switch account" }));
    expect(inputValue("Work Email Address")).toBe("");
    expect(screen.queryByRole("button", { name: "Switch account" })).toBeNull();
    expect(postCalls()).toEqual([]);
  } finally {
    remove.mockRestore();
  }
});

it.each([
  ["", "/dashboard"],
  ["/dashboard/reports?target=cart%20api#history", "/dashboard/reports?target=cart%20api#history"],
  ["https://other.invalid/", "/dashboard"],
  ["//other.invalid/", "/dashboard"],
  ["/\\other.invalid/", "/dashboard"],
])("returns a signed-in user to a local destination for %j", async (from, destination) => {
  history.replaceState(null, "", "/login?from=" + encodeURIComponent(from));
  const assign = observeNavigation();
  request.mockResolvedValueOnce(Response.json({})).mockResolvedValueOnce(Response.json({ user: { email, name: "  Owner  " } }));
  submitLogin();
  await waitFor(() => expect(assign).toHaveBeenCalledWith(destination));
  expect(assign).toHaveBeenCalledTimes(1);
  expect(localStorage.getItem("veydris_last_name")).toBe("Owner");
  expect(localStorage.getItem("veydris_last_email")).toBe(email);
  expect(JSON.parse(localStorage.getItem("veydris_user")!)).toEqual({ email, name: "  Owner  " });
});

it("finishes cookie sign-in when bootstrap and optional profile storage are unavailable", async () => {
  const assign = observeNavigation();
  request.mockRejectedValueOnce(new Error("Offline")).mockResolvedValueOnce(Response.json({ user: { email } }));
  const write = vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => { throw new Error("Storage full"); });
  try {
    submitLogin();
    await waitFor(() => expect(assign).toHaveBeenCalledWith("/dashboard"));
    expect(write).toHaveBeenCalled();
    expect(postCalls()).toHaveLength(1);
    expect(screen.queryByRole("alert")).toBeNull();
  } finally {
    write.mockRestore();
  }
});

it("keeps sign-up closed after a transport failure during availability checks", async () => {
  request.mockRejectedValueOnce(new TypeError("Offline"));
  render(<RegisterPage />);
  expect((await screen.findByRole("alert")).textContent).toContain("Registration status is unavailable");
  expect(screen.queryByRole("button", { name: "Create Free Workspace" })).toBeNull();
  expect(postCalls()).toEqual([]);
});
it.each([false, true])("opens a registered workspace even when storage is blocked (%s)", async blocked => {
  const assign = observeNavigation();
  request.mockResolvedValueOnce(Response.json({ setupRequired: false, publicRegistrationEnabled: true }))
    .mockResolvedValueOnce(Response.json({ user: { name: "Owner", email } }));
  render(<RegisterPage />);
  const button = await screen.findByRole("button", { name: "Create Free Workspace" });
  setField("Your Full Name", "  Owner  ");
  setField("Work Email Address", email);
  setField("Choose Master Password", password);
  const storage = vi.spyOn(Storage.prototype, "setItem");
  if (blocked) storage.mockImplementation(() => { throw new Error("No storage"); });
  try {
    fireEvent.click(button);
    await waitFor(() => expect(assign).toHaveBeenCalledWith("/dashboard"));
    expect(postCalls()).toHaveLength(1);
    if (!blocked) {
      expect(localStorage.getItem("veydris_last_name")).toBe("Owner");
      expect(localStorage.getItem("veydris_last_email")).toBe(email);
      expect(JSON.parse(localStorage.getItem("veydris_user")!)).toEqual({ email, name: "Owner" });
    }
  } finally {
    storage.mockRestore();
  }
});
it("rejects a short reset locally, retains the form on failed updates, then uses the confirmed session", async () => {
  history.replaceState(null, "", "/reset-password?token=" + token);
  const assign = observeNavigation();
  request.mockResolvedValueOnce(Response.json(resetInfo))
    .mockResolvedValueOnce(Response.json({ error: "Please retry this update" }, { status: 503 }))
    .mockRejectedValueOnce(new Error("Connection interrupted"))
    .mockResolvedValueOnce(Response.json({ success: true, user: { email } }));
  render(<ResetPasswordPage />);
  await screen.findByText(email);
  const form = screen.getByRole("button", { name: "Update password" }).closest("form")!;
  for (const value of ["short", password]) {
    setField("New Master Password", value);
    setField("Confirm Password", value);
    if (value === "short") {
      fireEvent.submit(form);
      await screen.findByText(/Password must be at least 8/);
      expect(postCalls()).toEqual([]);
    }
  }
  for (const message of ["Please retry this update", "Connection interrupted"]) {
    fireEvent.submit(form);
    await screen.findByText(message);
    expect(assign).not.toHaveBeenCalled();
    expect(localStorage.getItem("veydris_user")).toBeNull();
  }
  fireEvent.submit(form);
  await waitFor(() => expect(assign).toHaveBeenCalledWith("/dashboard"));
  expect(JSON.parse(localStorage.getItem("veydris_user")!)).toEqual({ email });
});
