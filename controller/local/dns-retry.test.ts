import { DatabaseSync } from "node:sqlite";
import { describe, expect, it, vi } from "vitest";
import type { Env } from "../src/config";
import { applyMigrations } from "../src/db-bootstrap";
import { upsertNode } from "../src/db";
import { upsertDNSRecord } from "../src/dns";
import { retryPendingNodeDNS, syncNodePublicIPs } from "../src/node-ip";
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
});
