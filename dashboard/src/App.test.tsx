import { fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import App from "./App";

const responses: Record<string, unknown> = {
  "/health": {
    status: "ok",
    mode: "development-only",
    pki_initialized: true,
    auth_enabled: false,
    issuer: "local",
  },
  "/metrics": { total: 2, valid: 1, expiring_30d: 1, expired: 0, revoked: 1, renewed: 0 },
  "/certificates": [],
  "/issuance/options": {
    kinds: ["server", "client"],
    revocation_reasons: ["unspecified"],
    max_validity_days: 3650,
  },
  "/ca": {
    issuer: "local",
    root: {
      role: "root",
      subject: "CN=Test Root",
      key_algorithm: "RSA-3072",
      signature_algorithm: "RSA-SHA256",
      not_valid_before: "2026-01-01T00:00:00+00:00",
      not_valid_after: "2036-01-01T00:00:00+00:00",
      sha256_fingerprint: "aa:bb",
    },
    issuing: {
      role: "issuing",
      subject: "CN=Test Issuing",
      key_algorithm: "RSA-3072",
      signature_algorithm: "RSA-SHA256",
      not_valid_before: "2026-01-01T00:00:00+00:00",
      not_valid_after: "2031-01-01T00:00:00+00:00",
      sha256_fingerprint: "cc:dd",
    },
  },
};

function mockFetch() {
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      const match = Object.keys(responses).find((path) => url.includes(path));
      const body = match ? responses[match] : [];
      return {
        ok: true,
        status: 200,
        statusText: "OK",
        json: async () => body,
        text: async () => JSON.stringify(body),
      } as Response;
    }),
  );
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("App", () => {
  it("renders the overview with live metrics", async () => {
    mockFetch();
    render(<App />);
    expect(screen.getByText("PKIon security dashboard")).toBeInTheDocument();
    expect(await screen.findByText("development-only")).toBeInTheDocument();
    expect(await screen.findByText("CN=Test Issuing")).toBeInTheDocument();
  });

  it("switches to the lifecycle tab", async () => {
    mockFetch();
    render(<App />);
    fireEvent.click(screen.getByRole("button", { name: "Lifecycle" }));
    expect(await screen.findByText("Certificate lifecycle")).toBeInTheDocument();
    expect(await screen.findByText("No certificates match this filter.")).toBeInTheDocument();
  });
});
