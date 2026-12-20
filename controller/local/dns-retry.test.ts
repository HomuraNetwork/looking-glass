import { DatabaseSync } from "node:sqlite";
import { describe, expect, it, vi } from "vitest";
import type { Env } from "../src/config";
import { applyMigrations } from "../src/db-bootstrap";
import { upsertNode } from "../src/db";
import { upsertDNSRecord } from "../src/dns";
import { retryPendingNodeDNS, syncManualNodeDNS, syncNodePublicIPs } from "../src/node-ip";
import { wrapSqliteDatabase } from "./sqlite";

vi.mock("../src/dns", () => ({ upsertDNSRecord: vi.fn(), deleteDNSRecord: vi.fn() }));
vi.mock("../src/runtime-secrets", () => ({ getRuntimeSecret: async () => "test" }));
vi.mock("../src/project-settings", () => ({ getStringProjectSetting: async () => "zone" }));

describe("dynamic DNS recovery", () => {
  it.each([false, true])("retries only current addresses (edited = %s)", async (edited) => {
    const database = wrapSqliteDatabase(new DatabaseSync(":memory:"));
    await applyMigrations(database);
    const env = { DB: database } as Env;
    const node = await upsertNode(database, {
      id: "edge", display_name: "Edge", domain: "edge.example.com", dynamic_ip: true, public_ipv4: "1.1.1.1",
    });
    const dns = vi.mocked(upsertDNSRecord).mockReset().mockRejectedValueOnce(new Error("temporary outage"));
    await syncNodePublicIPs(env, node.internal_id, { publicIPv4: "8.8.8.8" });
    expect(dns).toHaveBeenCalledTimes(1);
    if (edited) await database.prepare("UPDATE nodes SET domain = ? WHERE id = ?").bind("new.example.com", node.internal_id).run();
    await retryPendingNodeDNS(env);
    await retryPendingNodeDNS(env);
    expect(dns).toHaveBeenCalledTimes(edited ? 1 : 2);
    expect((await database.prepare("SELECT id FROM node_events WHERE type = 'dns_pending'").all()).results).toEqual([]);
  });

  it.each([false, true])("serializes a stalled retry with newer reports (same IP again = %s)", async (cycle) => {
    const database = wrapSqliteDatabase(new DatabaseSync(":memory:"));
    await applyMigrations(database);
    const env = { DB: database } as Env;
    const node = await upsertNode(database, {
      id: "edge", display_name: "Edge", domain: "edge.example.com", dynamic_ip: true, public_ipv4: "1.1.1.1",
    });
    const report = (publicIPv4: string) => syncNodePublicIPs(env, node.internal_id, { publicIPv4 });
    const pending = () => database.prepare("SELECT info FROM node_events WHERE type = 'dns_pending'").first<{ info: string }>();
    let resume!: () => void;
    let started!: () => void;
    const stalled = new Promise<void>((resolve) => { resume = resolve; });
    const writing = new Promise<void>((resolve) => { started = resolve; });
    const dns = vi.mocked(upsertDNSRecord).mockReset()
      .mockRejectedValueOnce(new Error("outage"))
      .mockImplementationOnce(async (_token, _zone, record) => {
        started();
        await stalled;
        return { ...record, action: "updated" };
      })
      .mockRejectedValueOnce(new Error("newer write failed"));
    await report("8.8.8.8");
    const first = await pending();
    const retry = retryPendingNodeDNS(env);
    await writing;
    await report("9.9.9.9");
    if (cycle) await report("8.8.8.8");
    const replacement = await pending();
    expect(replacement?.info).not.toBe(first?.info);
    await retryPendingNodeDNS(env);
    expect(dns).toHaveBeenCalledTimes(2);
    resume();
    await retry;
    const latest = cycle ? "8.8.8.8" : "9.9.9.9";
    expect(dns.mock.calls.map((call) => call[2].content)).toEqual(["8.8.8.8", "8.8.8.8", latest]);
    expect(await pending()).toEqual(replacement);
    await retryPendingNodeDNS(env);
    expect(dns.mock.calls[3][2].content).toBe(latest);
    expect(await pending()).toBeNull();
  });

  it("keeps retries for records outside a manual DNS write", async () => {
    const database = wrapSqliteDatabase(new DatabaseSync(":memory:"));
    await applyMigrations(database);
    const env = { DB: database } as Env;
    const node = await upsertNode(database, {
      id: "edge", display_name: "Edge", domain: "edge.example.com", domain_v4: "v4.example.com", dynamic_ip: true,
    });
    const dns = vi.mocked(upsertDNSRecord).mockReset().mockRejectedValueOnce(new Error("outage"));
    await syncNodePublicIPs(env, node.internal_id, { publicIPv4: "8.8.8.8" });
    const credentials = { token: "test", zoneID: "zone" };
    await syncManualNodeDNS(database, node.internal_id, credentials, [{ type: "A", name: "draft.example.com", content: "1.1.1.1" }]);
    await syncManualNodeDNS(database, node.internal_id, credentials, [{ type: "A", name: "edge.example.com", content: "9.9.9.9" }]);
    dns.mockClear();
    await retryPendingNodeDNS(env);
    expect(dns.mock.calls.map((call) => call[2])).toEqual([{ type: "A", name: "v4.example.com", content: "8.8.8.8" }]);
    expect((await database.prepare("SELECT id FROM node_events WHERE type = 'dns_pending'").all()).results).toEqual([]);
  });
});
