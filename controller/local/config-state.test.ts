import { DatabaseSync } from "node:sqlite";
import { expect, it } from "vitest";
import { wrapSqliteDatabase } from "./sqlite";
import { applyMigrations } from "../src/db-bootstrap";
import { listAdminNodes, upsertNode } from "../src/db";
import { handleNodeControlSync } from "../src/node-control";
import { issueNodeToken } from "../src/node-tokens";
import { nodeDNSPlan, syncManualNodeDNS } from "../src/node-ip";
import { generateRuntimeSecretValue, setRuntimeSecret, listRuntimeSecretStatus } from "../src/runtime-secrets";

it("separates DNS, metadata, staged and running revisions with real SQLite", async () => {
  const db = wrapSqliteDatabase(new DatabaseSync(":memory:"));
  await applyMigrations(db);
  const input = { id: "edge", domain: "edge.example.org", display_name: "Edge", features: ["ping", "mtr"] };
  const { internal_id: id } = await upsertNode(db, input);
  const token = await issueNodeToken(db, id);
  const read = async () => (await listAdminNodes(db))[0];
  const report = async (type: string, version: number) => handleNodeControlSync(
    new Request("https://example.org/_lg/control/sync", {
      method: "POST", headers: { authorization: "Bearer " + token, "content-type": "application/json" },
      body: JSON.stringify({ type, version }),
    }), { DB: db },
  );
  expect((await report("config_applied", 1)).ok).toBe(true);
  const plan = nodeDNSPlan(null, await read());
  await upsertNode(db, { ...input, display_name: "New", features: ["mtr", "ping"], buy_url: "https://example.org", domain_v4: "v4.example.org" });
  expect(await read()).toMatchObject({ config_version: 1, config_applied_version: 1 });
  await expect(syncManualNodeDNS(db, id, { token: "", zoneID: "" }, [], plan)).rejects.toThrow("node_changed");
  await upsertNode(db, { ...input, features: ["ping"] });
  expect((await report("config_staged", 2)).ok).toBe(true);
  expect(await read()).toMatchObject({ config_version: 2, config_staged_version: 2, config_applied_version: 1 });
  await report("config_applied", 2);
  await report("config_applied", 1);
  expect((await read()).config_staged_version).toBeUndefined();
  expect((await read()).config_applied_version).toBe(2);
  await db.prepare("UPDATE nodes SET agent_public_key = 'enrolled' WHERE id = ?").bind(id).run();
  const key = "LG_CONFIG_SIGN_JWK";
  const value = await generateRuntimeSecretValue(key);
  await setRuntimeSecret(db, key, value);
  await setRuntimeSecret(db, key, value);
  expect((await read()).config_version).toBe(2);
  await setRuntimeSecret(db, key, await generateRuntimeSecretValue(key));
  expect((await read()).config_version).toBe(3);
  const secrets = await listRuntimeSecretStatus(db);
  expect(secrets.find(entry => entry.key === key)).toMatchObject({ configured: true, curve: "P-384" });
  expect(JSON.stringify(secrets)).not.toContain(JSON.parse(value).d);
});
