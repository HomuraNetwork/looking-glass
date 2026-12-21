import { describe, expect, it } from "vitest";
import { DatabaseSync } from "node:sqlite";
import { applyMigrations } from "../src/db-bootstrap";
import { deleteNode, enrolledFeatures, getAdminNode, getAdminNodeBySlug, getNode, getNodeByInternalID, listAdminNodes, listNodes, nodeTaskError, reorderNodes, upsertNode } from "../src/db";
import { wrapSqliteDatabase } from "./sqlite";

async function db() {
  const database = wrapSqliteDatabase(new DatabaseSync(":memory:"));
  await applyMigrations(database);
  return database;
}

async function insertNode(database: Awaited<ReturnType<typeof db>>, id: string, order: number | null = null): Promise<void> {
  await database
    .prepare(
      `INSERT INTO nodes (id, slug, domain, display_name, display_label, profile_id, enabled, hidden, maintenance, dynamic_ip, display_order, agent_public_key, capabilities, created_at, updated_at)
       VALUES (?, ?, ?, ?, '', 'default', 1, 0, 0, 0, ?, 'k', '["ping"]', 0, 0)`,
    )
    .bind(id, id, `${id}.example.com`, id, order)
    .run();
}

const ids = (nodes: Array<{ id: string }>) => nodes.map((node) => node.id);

describe("node display order", () => {
  it("targets only one internal ID even when a legacy slug matches it", async () => {
    const database = await db();
    await insertNode(database, "a", 2);
    await insertNode(database, "b", 3);
    await database.prepare("UPDATE nodes SET slug = 'first' WHERE id = 'a'").run();
    await database.prepare("UPDATE nodes SET slug = 'a' WHERE id = 'b'").run();
    expect(await getNode(database, "a")).toMatchObject({ internal_id: "b", domain: "b.example.com" });
    expect(await getNode(database, "b")).toBeNull();
    expect(await getNodeByInternalID(database, "a")).toMatchObject({ id: "first" });
    expect(await getAdminNodeBySlug(database, "a")).toMatchObject({ internal_id: "b" });
    expect((await getAdminNode(database, "a"))?.internal_id).toBe("a");
    await database.prepare("UPDATE nodes SET hidden = 1 WHERE id = 'b'").run();
    expect(await getNode(database, "a")).toBeNull();
    expect(await reorderNodes(database, ["a"])).toBe(1);
    expect(await deleteNode(database, "a")).toBe(true);
    expect(await getAdminNode(database, "a")).toBeNull();
    expect(await getNodeByInternalID(database, "a")).toBeNull();
    expect(await reorderNodes(database, ["a"])).toBe(0);
    expect(await listAdminNodes(database)).toMatchObject([{ internal_id: "b", display_order: 3 }]);
  });

  it("distinguishes empty tools from omitted tools and rejects duplicate creates", async () => {
    const database = await db();
    await insertNode(database, "edge");
    const input = { id: "edge", display_name: "Edge", domain: "edge.example.com" };
    expect((await upsertNode(database, input)).features).toEqual(["ping"]);
    await expect(upsertNode(database, { ...input, create_only: true })).rejects.toThrow(/UNIQUE/i);
    expect((await upsertNode(database, { ...input, features: [] })).features).toEqual([]);
  });

  it("preserves disabled tools on enrollment and blocks new maintenance jobs", async () => {
    const database = await db();
    await insertNode(database, "edge");
    const node = (await listNodes(database))[0];
    expect(enrolledFeatures(node.features, ["ping", "mtr"])).toEqual(["ping"]);
    expect(enrolledFeatures([], ["ping"])).toEqual([]);
    expect(nodeTaskError(node, "ping")).toBeNull();
    expect(nodeTaskError(node, "mtr")).toBe("feature_disabled");
    expect(nodeTaskError({ ...node, maintenance: true }, "ping")).toBe("node_maintenance");
  });

  it("sorts by display_order, with null last and slug as tiebreak", async () => {
    const database = await db();
    await insertNode(database, "b", 2);
    await insertNode(database, "a", 1);
    await insertNode(database, "z", null);
    await insertNode(database, "c", null);
    // Ordered rows first (1,2), then unordered rows in slug order.
    expect(ids(await listAdminNodes(database))).toEqual(["a", "b", "c", "z"]);
    expect(ids(await listNodes(database))).toEqual(["a", "b", "c", "z"]);
  });

  it("reorders by assigning contiguous ranks top-first", async () => {
    const database = await db();
    await insertNode(database, "a", 1);
    await insertNode(database, "b", 2);
    await insertNode(database, "c", 3);
    await reorderNodes(database, ["c", "a", "b"]);
    const nodes = await listAdminNodes(database);
    expect(ids(nodes)).toEqual(["c", "a", "b"]);
    expect(nodes.map((node) => node.display_order)).toEqual([1, 2, 3]);
  });

  it("places previously-unordered nodes when they are included in a reorder", async () => {
    const database = await db();
    await insertNode(database, "a", 1);
    await insertNode(database, "b", null);
    await reorderNodes(database, ["b", "a"]);
    expect(ids(await listAdminNodes(database))).toEqual(["b", "a"]);
  });

  it("leaves nodes not listed in a partial reorder in place", async () => {
    const database = await db();
    await insertNode(database, "a", 1);
    await insertNode(database, "b", 2);
    await insertNode(database, "c", 3);
    // Only reorder two; "c" keeps its rank.
    await reorderNodes(database, ["b", "a"]);
    const nodes = await listAdminNodes(database);
    expect(nodes.find((node) => node.id === "c")?.display_order).toBe(3);
  });
});
