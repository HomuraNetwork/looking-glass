// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { KeyMigration } from "./KeyMigration";

const api = vi.hoisted(() => ({
  reviewKeyMigration: vi.fn(), runKeyMigration: vi.fn(), listAdminRuntimeSecrets: vi.fn(),
  listAdminCertificates: vi.fn(), registerZeroSSLEAB: vi.fn(), beginAdminCertificateOrder: vi.fn(),
  finalizeAdminCertificateOrder: vi.fn(),
}));
vi.mock("@/lib/api", () => api);
let root: Root;
const button = (label: string) => Array.from(document.querySelectorAll("button")).find(b => b.textContent === label)!;
const click = async (el: HTMLElement) => act(async () => { el.click(); });
const checkbox = (text: string) => Array.from(document.querySelectorAll("label"))
  .find(l => l.textContent?.includes(text))!.querySelector("input")!;

beforeEach(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.resetAllMocks();
  root = createRoot(document.createElement("div"));
  api.reviewKeyMigration.mockResolvedValue({ digest: "revision", keys: [], nodes: [] });
  api.listAdminRuntimeSecrets.mockResolvedValue([]);
  api.listAdminCertificates.mockResolvedValue({ managed_domains: ["*.example.org"] });
  api.registerZeroSSLEAB.mockResolvedValue({});
  api.beginAdminCertificateOrder.mockResolvedValue({ status: "skipped" });
  api.runKeyMigration.mockResolvedValue({ status: "applied" });
});
afterEach(() => {
  act(() => root.unmount());
  vi.unstubAllGlobals();
});
async function review(eabID = "") {
  const host = document.createElement("div");
  root = createRoot(host);
  act(() => root.render(<KeyMigration enabled provider="zerossl" email="lg@example.org" eabID={eabID}
    onSetting={vi.fn()} onSecret={vi.fn()} onRefresh={vi.fn()} />));
  await click(host.querySelector("button")!);
}

it("requires separate consent before registering ZeroSSL and requesting issuance", async () => {
  await review();
  await click(checkbox("Reissue now"));
  expect(button("Migrate and deploy").disabled).toBe(true);
  expect(api.registerZeroSSLEAB).not.toHaveBeenCalled();
  await click(checkbox("ZeroSSL terms"));
  await click(button("Migrate and deploy"));
  expect(api.registerZeroSSLEAB).toHaveBeenCalledWith("lg@example.org", true);
  expect(api.beginAdminCertificateOrder).toHaveBeenCalledTimes(1);
});

it("migrates signing keys and nodes without running ACME account re-registration", async () => {
  api.listAdminRuntimeSecrets.mockResolvedValue([
    { key: "ACME_ACCOUNT_JWK", configured: true, curve: "P-256" },
    { key: "ACME_EAB_HMAC_KEY", configured: true },
  ]);
  api.reviewKeyMigration.mockResolvedValue({ digest: "before", keys: ["LG_TOKEN_SIGN_JWK"], nodes: [] });
  await review("saved");
  expect(api.runKeyMigration).not.toHaveBeenCalled();
  await click(checkbox("Reissue now"));
  await click(button("Migrate and deploy"));
  expect(api.runKeyMigration.mock.calls).toEqual([["cluster", "before"]]);
  expect(api.registerZeroSSLEAB).not.toHaveBeenCalled();
  expect(api.beginAdminCertificateOrder).toHaveBeenCalledTimes(1);
});

it("blocks switching while an enrolled node still needs to apply configuration", async () => {
  api.reviewKeyMigration.mockResolvedValue({ digest: "pending", keys: [], nodes: [{ name: "edge", legacy: true, pending: true }] });
  await review();
  expect(button("Migrate and deploy").disabled).toBe(true);
  expect(document.querySelector('[role="alert"]')?.textContent).toContain("edge");
});

it("shows the real CA response when resolving legacy rollover state fails", async () => {
  api.reviewKeyMigration.mockResolvedValue({ accountPending: true, digest: "pending", keys: [], nodes: [] });
  await review();
  api.runKeyMigration.mockResolvedValueOnce({
    status: "error",
    step: "legacy_lookup",
    reason: "acme_request_failed:500: urn:ietf:params:acme:error:serverInternal: Not yet implemented",
    error: { response: '{"type":"urn:ietf:params:acme:error:serverInternal","detail":"Not yet implemented"}' },
  });
  await click(button("Resolve legacy ACME state"));
  expect(document.body.textContent).toContain("legacy_lookup:");
  expect(document.body.textContent).toContain("CA response:");
});
