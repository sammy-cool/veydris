import { EventEmitter } from "node:events";
import { afterEach, beforeEach, describe, it, expect, vi } from "vitest";
import { inspectTargetTlsAndHealth } from "@/lib/scanner/tlsInspector";

const { lookupMock, connectMock, httpRequestMock, httpsRequestMock } = vi.hoisted(() => ({
  lookupMock: vi.fn(),
  connectMock: vi.fn(),
  httpRequestMock: vi.fn(),
  httpsRequestMock: vi.fn(),
}));

vi.mock("node:dns/promises", () => ({ lookup: lookupMock }));
vi.mock("node:tls", () => ({ default: { connect: connectMock } }));
vi.mock("node:http", () => ({ default: { request: httpRequestMock } }));
vi.mock("node:https", () => ({ default: { request: httpsRequestMock } }));

const HOST = "tls-fixture.veydris.test";
const NOW = Date.UTC(2026, 0, 1);
const VALID_TO = new Date(NOW + 60 * 24 * 60 * 60 * 1000).toUTCString();

function httpResponseFixture(
  _url: URL,
  _options: unknown,
  onResponse: (response: {
    statusCode: number;
    headers: Record<string, string>;
    resume: () => void;
  }) => void
) {
  return Object.assign(new EventEmitter(), {
    end: vi.fn(() => queueMicrotask(() => onResponse({
      statusCode: 200,
      headers: { server: "fixture-server", "strict-transport-security": "max-age=31536000" },
      resume: vi.fn(),
    }))),
    destroy: vi.fn(),
  });
}

describe("Automated TLS & Health Inspector", () => {
  beforeEach(() => {
    vi.resetAllMocks();
    vi.spyOn(Date, "now").mockReturnValue(NOW);
    lookupMock.mockResolvedValue([{ address: "93.184.216.34", family: 4 }]);
    httpRequestMock.mockImplementation(httpResponseFixture);
    httpsRequestMock.mockImplementation(httpResponseFixture);
    connectMock.mockImplementation((_port: number, _host: string, _options: unknown, onConnect: () => void) => {
      const socket = Object.assign(new EventEmitter(), {
        authorized: true,
        getPeerCertificate: () => ({
          issuer: { O: "Fixture CA" },
          subject: { CN: HOST },
          valid_to: VALID_TO,
        }),
        end: vi.fn(),
        destroy: vi.fn(),
      });
      queueMicrotask(onConnect);
      return socket;
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("detects plain HTTP URLs and marks SSL status as None", async () => {
    const result = await inspectTargetTlsAndHealth(`http://${HOST}`);
    expect(result.sslStatus).toBe("None");
    expect(result.securityScore).toBe(65);
    expect(result.hstsEnforced).toBe(false);
    expect(result.httpStatus).toBe(200);
    expect(connectMock).not.toHaveBeenCalled();
    expect(httpRequestMock).toHaveBeenCalledOnce();
  });

  it("handles DNS failures without opening a connection", async () => {
    lookupMock.mockRejectedValueOnce(Object.assign(new Error("Fixture DNS failure"), { code: "ENOTFOUND" }));
    const result = await inspectTargetTlsAndHealth(`https://${HOST}`);
    expect(result.sslStatus).toBe("Unreachable");
    expect(result.securityScore).toBe(40);
    expect(connectMock).not.toHaveBeenCalled();
    expect(httpsRequestMock).not.toHaveBeenCalled();
  });

  it("rejects malformed URLs before resolving DNS", async () => {
    const result = await inspectTargetTlsAndHealth("https://[invalid");
    expect(result.sslStatus).toBe("Unreachable");
    expect(lookupMock).not.toHaveBeenCalled();
    expect(connectMock).not.toHaveBeenCalled();
  });

  it("blocks private DNS results before inspecting TLS or HTTP", async () => {
    lookupMock.mockResolvedValueOnce([{ address: "127.0.0.1", family: 4 }]);
    const result = await inspectTargetTlsAndHealth(`https://${HOST}`);
    expect(result.sslStatus).toBe("Unreachable");
    expect(result.securityScore).toBe(40);
    expect(connectMock).not.toHaveBeenCalled();
    expect(httpsRequestMock).not.toHaveBeenCalled();
  });

  it("evaluates a valid certificate and HTTP security headers from transport fixtures", async () => {
    const result = await inspectTargetTlsAndHealth(`https://${HOST}`);
    expect(result.sslStatus).toBe("Valid");
    expect(result.securityScore).toBe(100);
    expect(result.certInfo).toEqual({
      issuer: "Fixture CA",
      subject: HOST,
      validTo: VALID_TO,
      daysRemaining: 60,
    });
    expect(result.httpStatus).toBe(200);
    expect(result.serverBanner).toBe("fixture-server");
    expect(result.hstsEnforced).toBe(true);
    expect(connectMock).toHaveBeenCalledOnce();
    expect(httpsRequestMock).toHaveBeenCalledOnce();
  });
});

describe("TLS certificate and reachability evidence", () => {
  const day = 86_400_000;
  function socketFixture(
    _port: number, _host: string, _options: unknown, onConnect: () => void,
    settings: { validTo?: string; error?: string; event?: "error" | "timeout"; readError?: string } = {},
  ) {
    const socket = Object.assign(new EventEmitter(), {
      authorized: !settings.error,
      authorizationError: settings.error,
      getPeerCertificate: () => {
        if (settings.readError) throw new Error(settings.readError);
        return { issuer: { O: ["Fixture CA"] }, subject: { CN: HOST }, valid_to: settings.validTo ?? VALID_TO };
      },
      end: vi.fn(),
      destroy: vi.fn(),
    });
    queueMicrotask(() => {
      if (settings.event === "error") {
        socket.emit("error", Object.assign(new Error("Fixture connection refused"), { code: "ECONNREFUSED" }));
      } else if (settings.event === "timeout") {
        socket.emit("timeout");
      } else {
        onConnect();
      }
    });
    return socket;
  }

  beforeEach(() => {
    vi.resetAllMocks();
    vi.spyOn(Date, "now").mockReturnValue(NOW);
    lookupMock.mockResolvedValue([{ address: "93.184.216.34", family: 4 }]);
    httpsRequestMock.mockImplementation(httpResponseFixture);
    connectMock.mockImplementation(socketFixture);
  });

  afterEach(() => vi.restoreAllMocks());

  it.each([
    [day / 4, "Expiring", 80, 1],
    [-day, "Invalid", 50, -1],
  ] as const)("distinguishes a certificate valid for a fraction of a day from an expired one (%s ms)", async (remaining, status, score, days) => {
    const validTo = new Date(NOW + remaining).toUTCString();
    connectMock.mockImplementationOnce((port, host, options, onConnect) =>
      socketFixture(port, host, options, onConnect, { validTo }));
    const result = await inspectTargetTlsAndHealth(`https://${HOST}:8443`);
    expect(result).toMatchObject({ sslStatus: status, securityScore: score, certInfo: { validTo, daysRemaining: days } });
    expect(connectMock.mock.calls[0].slice(0, 2)).toEqual([8443, HOST]);
  });

  it("does not deduct for a missing security header when the header request timed out", async () => {
    const req = Object.assign(new EventEmitter(), {
      end: vi.fn(() => queueMicrotask(() => req.emit("timeout"))),
      destroy: vi.fn(),
    });
    httpsRequestMock.mockReturnValueOnce(req);
    const result = await inspectTargetTlsAndHealth(`https://${HOST}`);
    expect(result).toMatchObject({ sslStatus: "Valid", securityScore: 100 });
    expect(result.hstsEnforced).toBeUndefined();
    expect(result.httpStatus).toBeUndefined();
    expect(req.destroy).toHaveBeenCalledOnce();
  });

  it("records absent HSTS when a response actually has no header", async () => {
    httpsRequestMock.mockImplementationOnce((_url, _options, respond) => ({
      on: vi.fn(), end: () => respond({ statusCode: 204, headers: {}, resume: vi.fn() }),
    }));
    const result = await inspectTargetTlsAndHealth(`https://${HOST}`);
    expect(result).toMatchObject({ sslStatus: "Valid", securityScore: 90, httpStatus: 204, hstsEnforced: false });
  });

  it("preserves certificate rejection evidence even when HTTP responds", async () => {
    connectMock.mockImplementationOnce((port, host, options, onConnect) =>
      socketFixture(port, host, options, onConnect, { error: "Fixture chain not trusted" }));
    const result = await inspectTargetTlsAndHealth(`https://${HOST}`);
    expect(result).toMatchObject({
      sslStatus: "Invalid", securityScore: 45, certInfo: { issuer: "Fixture CA", error: "Fixture chain not trusted" },
    });
  });

  it("uses the successful fixture handshake after the preferred address family fails", async () => {
    connectMock.mockImplementationOnce((port, host, options, onConnect) =>
      socketFixture(port, host, options, onConnect, { event: "error" }));
    const result = await inspectTargetTlsAndHealth(`https://${HOST}`);
    expect(result).toMatchObject({ sslStatus: "Valid", hstsEnforced: true });
    expect(connectMock).toHaveBeenCalledTimes(2);
    expect(connectMock.mock.calls[0][2].family).toBe(4);
    expect(connectMock.mock.calls[1][2].family).toBeUndefined();
    expect(httpsRequestMock).toHaveBeenCalledOnce();
  });

  it("records two fixture transport timeouts as unreachable and skips the HTTP request", async () => {
    connectMock.mockImplementation((port, host, options, onConnect) =>
      socketFixture(port, host, options, onConnect, { event: "timeout" }));
    const result = await inspectTargetTlsAndHealth(`https://${HOST}`);
    expect(result).toMatchObject({ sslStatus: "Unreachable", securityScore: 35 });
    expect(connectMock).toHaveBeenCalledTimes(2);
    expect(httpsRequestMock).not.toHaveBeenCalled();
  });

  it("preserves the fixture certificate-reading failure as an invalid certificate", async () => {
    connectMock.mockImplementationOnce((port, host, options, onConnect) =>
      socketFixture(port, host, options, onConnect, { readError: "Fixture certificate could not be read" }));
    const result = await inspectTargetTlsAndHealth(`https://${HOST}`);
    expect(result).toMatchObject({ sslStatus: "Invalid", certInfo: { error: "Fixture certificate could not be read" } });
  });
});
