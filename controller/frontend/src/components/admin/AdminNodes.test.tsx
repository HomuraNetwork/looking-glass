// @vitest-environment jsdom
import { act, createElement } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const { checkAdminNodeMock } = vi.hoisted(() => ({ checkAdminNodeMock: vi.fn() }));

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return {
    ...actual,
    checkAdminNode: checkAdminNodeMock,
    syncAdminNode: vi.fn(),
    // The component imports these; give inert implementations so rendering
    // does not hit the network. None are exercised by this test.
    upsertAdminNode: vi.fn(),
    deleteAdminNode: vi.fn(),
    issueAdminNodeInit: vi.fn(),
    upsertAdminNodeDNS: vi.fn(),
  };
});

import { AdminNodes, formatNodeTime, type DNSConfig } from "./AdminNodes";
import { syncAdminNode, upsertAdminNode, upsertAdminNodeDNS, type AdminNode } from "@/lib/api";

(globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const dnsConfig: DNSConfig = { base: "example.com", v4Base: "", v6Base: "", singleBase: true, mode: "id", prefix: "", autoDNS: false };

function node(overrides: Partial<AdminNode> = {}): AdminNode {
  return {
    id: "edge01",
    internal_id: "edge01",
    domain: "edge01.example.com",
    display_name: "Edge 01",
    features: ["ping"],
    enabled: true,
    hidden: false,
    config_version: 1,
    config_applied_version: 1,
    created_at: 0,
    updated_at: 0,
    ...overrides,
  } as AdminNode;
}

describe("formatNodeTime", () => {
  beforeEach(() => {
    vi.spyOn(Date, "now").mockReturnValue(1_800_000_000_000);
  });

  afterEach(() => {
    vi.mocked(Date.now).mockRestore();
  });

  it("renders past timestamps as 'ago'", () => {
    const now = Date.now() / 1000;
    expect(formatNodeTime(now - 5)).toBe("just now");
    expect(formatNodeTime(now - 120)).toBe("2m ago");
    expect(formatNodeTime(now - 7200)).toBe("2h ago");
  });

  it("renders future timestamps (e.g. a certificate expiry) as 'in', not 'just now'", () => {
    const now = Date.now() / 1000;
    expect(formatNodeTime(now + 7200)).toBe("in 2h");
    expect(formatNodeTime(now + 30)).toBe("in <1m");
    expect(formatNodeTime(now + 3 * 24 * 3600)).toBe("in 3d");
    // Beyond a week it falls back to an absolute date, not a bogus "just now".
    const far = formatNodeTime(now + 89 * 24 * 3600);
    expect(far).not.toBe("just now");
    expect(far).toMatch(/\d/);
  });

  it("treats a missing timestamp as never", () => {
    expect(formatNodeTime(0)).toBe("never");
    expect(formatNodeTime(undefined)).toBe("never");
  });
});

describe("AdminNodes check refresh", () => {  let root: Root | null = null;
  let container: HTMLDivElement | null = null;

  beforeEach(() => {
    checkAdminNodeMock.mockReset();
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);
  });

  afterEach(() => {
    if (root) act(() => root?.unmount());
    container?.remove();
  });

  it("only requests restart for a confirmed download of the current revision", async () => {
    async function render(applied: number, staged?: number) {
      await act(async () => root?.render(createElement(AdminNodes, {
        nodes: [node({ config_version: 4, config_applied_version: applied, config_staged_version: staged })],
        dnsConfig, onDNSConfig: vi.fn(), onSaved: vi.fn(), onError: vi.fn(), onRefresh: vi.fn(), busy: "", setBusy: vi.fn(),
      })));
      return container?.textContent;
    }
    expect(await render(2, 3)).toContain("config pending");
    expect(await render(2, 4)).toContain("restart required");
    expect(await render(4, 4)).not.toMatch(/restart required|config pending/);
  });

  it("retries an unconfirmed revision using the internal id and refreshes the node", async () => {
    vi.mocked(syncAdminNode).mockResolvedValueOnce({ status: "pending" });
    const refresh = vi.fn();
    const saved = vi.fn();
    await act(async () => root!.render(createElement(AdminNodes, {
      nodes: [node({ internal_id: "internal", config_version: 4, config_applied_version: 3, last_seen_at: 10 })],
      dnsConfig, onDNSConfig: vi.fn(), onSaved: saved, onError: vi.fn(), onRefresh: refresh, busy: "", setBusy: vi.fn(),
    })));
    const button = Array.from(container!.querySelectorAll("button")).find(el => el.textContent === "Sync now");
    await act(async () => button!.click());
    expect(syncAdminNode).toHaveBeenCalledWith("internal");
    expect(refresh).toHaveBeenCalledTimes(1);
    expect(saved).toHaveBeenCalledWith(expect.stringContaining("awaiting confirmation"));
  });

  it("reports a saved node before DNS and waits for confirmation before replacing a record", async () => {
    const plan = { internal_id: "edge01", version: 1, stale: [], create: true };
    const review = [{
      action: "replace" as const, record_id: "cf-id", comment: "", zone: "zone", type: "A" as const,
      name: "edge.example.com", content: "192.0.2.9", current: "192.0.2.1",
    }];
    const saved = vi.fn();
    const onError = vi.fn();
    vi.mocked(upsertAdminNode).mockResolvedValueOnce({ node: node(), dns_plan: plan });
    let finish!: () => void;
    vi.mocked(upsertAdminNodeDNS).mockReset().mockImplementationOnce(() => new Promise((resolve) => {
      finish = () => resolve({ review, records: [], failures: [], deleted: [] });
    })).mockRejectedValueOnce(new Error("provider unavailable"));
    await act(async () => root?.render(createElement(AdminNodes, {
      nodes: [], dnsConfig: { ...dnsConfig, autoDNS: true }, onDNSConfig: vi.fn(), onSaved: saved, onError,
      onRefresh: vi.fn(), busy: "", setBusy: vi.fn(),
    })));
    const click = async (label: string) => {
      const button = Array.from(document.querySelectorAll("button")).find((b) => b.textContent?.trim() === label);
      expect(button, label).toBeDefined();
      await act(async () => { button!.click(); });
    };
    await click("Add Node");
    await click("Create Node");
    expect(saved).toHaveBeenCalledWith("Saved edge01");
    await act(async () => finish());
    expect(document.body.textContent).toContain("192.0.2.1 → 192.0.2.9");
    expect(upsertAdminNodeDNS).toHaveBeenCalledTimes(1);
    await click("Replace listed records");
    expect(upsertAdminNodeDNS).toHaveBeenLastCalledWith({ plan }, review);
    expect(document.body.textContent).toContain("DNS needs manual attention");
    expect(document.body.textContent).toContain("Saved edge01");
    expect(onError).not.toHaveBeenCalled();
  });

  it("refreshes the node list after a check so the liveness badge updates in place", async () => {
    checkAdminNodeMock.mockResolvedValue({
      healthy: false,
      domain: "edge01.example.com",
      checked_at: 1,
      checks: { generate_204: { ok: false, duration_ms: 5000, error: "timeout" }, info: { ok: false, duration_ms: 5000, error: "timeout" } },
    });
    const onRefresh = vi.fn();

    await act(async () => root?.render(createElement(AdminNodes, {
      nodes: [node()],
      dnsConfig,
      onDNSConfig: vi.fn(),
      onSaved: vi.fn(),
      onError: vi.fn(),
      onRefresh,
      busy: "",
      setBusy: vi.fn(),
    })));
    await act(async () => { await new Promise((r) => setTimeout(r, 10)); });

    const buttons = Array.from(container?.querySelectorAll("button") ?? []);
    const check = buttons.find((button) => button.textContent?.includes("Check"));
    expect(check, "Check button not found").toBeDefined();
    await act(async () => check?.click());
    await act(async () => { await new Promise((r) => setTimeout(r, 10)); });

    expect(checkAdminNodeMock).toHaveBeenCalledWith("edge01");
    // The availability badge reads node.availability from the parent list, so
    // the check must trigger a refresh rather than only updating local state.
    expect(onRefresh).toHaveBeenCalled();
  });
});
