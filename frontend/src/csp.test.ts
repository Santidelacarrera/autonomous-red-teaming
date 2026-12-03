import { describe, expect, it } from "vitest";
import { buildCsp } from "../csp";

describe("buildCsp", () => {
  it("keeps connect-src same-origin by default and for relative API paths", () => {
    expect(buildCsp({})).toContain("connect-src 'self';");
    expect(buildCsp({ VITE_API_BASE_URL: "/api-proxy" })).toContain("connect-src 'self';");
  });

  it("adds the OIDC issuer and API origins (no path) when configured", () => {
    const csp = buildCsp({ VITE_OIDC_ISSUER: "https://idp.example.com/realms/art", VITE_API_BASE_URL: "https://api.example.com/v1/" });
    expect(csp).toContain("connect-src 'self' https://idp.example.com https://api.example.com;");
    expect(csp).toContain("default-src 'none'");
  });

  it("rejects malformed or non-http origins at build time", () => {
    expect(() => buildCsp({ VITE_OIDC_ISSUER: "idp.example.com" })).toThrow(/VITE_OIDC_ISSUER/);
    expect(() => buildCsp({ VITE_API_BASE_URL: "javascript:alert(1)" })).toThrow(/http or https/);
  });
});
