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
