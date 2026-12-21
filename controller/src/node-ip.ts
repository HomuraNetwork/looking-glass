import { Env } from "./config";
import { acquireTaskLock, releaseTaskLock } from "./task-lock";
import type { SqlDatabase } from "./runtime";
import { getAdminNode, type NodeUpsert, PublicNode, upsertNode } from "./db";
import { deleteDNSRecord, type DNSRecord, upsertDNSRecord } from "./dns";
import { RequestError } from "./http";
import { workerWarn } from "./log";
import { getStringProjectSetting } from "./project-settings";
import { getRuntimeSecret } from "./runtime-secrets";
import { isIPAddress } from "./ip-guard";

export interface NodeIPReport {
  publicIPv4?: string;
  publicIPv6?: string;
  syncDNS?: boolean;
}

export interface NodeIPSyncResult {
  node: PublicNode;
  changed: boolean;
  dns?: {
    records: Array<{ type: "A" | "AAAA"; name: string; content: string; action: string }>;
    deleted: Array<{ type: "A" | "AAAA"; name: string; action: string }>;
  };
}

export async function syncNodePublicIPs(env: Env, nodeID: string, report: NodeIPReport = {}): Promise<NodeIPSyncResult | null> {
  if (!env.DB) return null;
  const current = await getAdminNode(env.DB, nodeID);
  if (!current) return null;
  const internalNodeID = current.internal_id;

  let node = current;
  let changed = false;
  let credentials: Credentials | null | undefined;
  for (let attempt = 0; attempt < 2; attempt++) {
    const nextIPv4 = resolveReportedIP(node.public_ipv4 ?? "", report.publicIPv4, node.dynamic_ip);
    const nextIPv6 = resolveReportedIP(node.public_ipv6 ?? "", report.publicIPv6, node.dynamic_ip);
    if (nextIPv4 === (node.public_ipv4 ?? "") && nextIPv6 === (node.public_ipv6 ?? "")) break;
    if (credentials === undefined) credentials = report.syncDNS === false ? null : await dnsCredentials(env);

    const now = Math.floor(Date.now() / 1000);
    const guard = "id = ? AND config_version = ? AND public_ipv4 IS ? AND public_ipv6 IS ?";
    const expected = [internalNodeID, node.config_version, node.public_ipv4 ?? null, node.public_ipv6 ?? null];
    const update = env.DB.prepare(
      `UPDATE nodes SET public_ipv4 = ?, public_ipv6 = ?, config_version = config_version + 1, updated_at = ?
       WHERE ${guard}`,
    ).bind(nextIPv4 || null, nextIPv6 || null, now, ...expected);

    let enqueue;
    if (credentials) {
      // Check the same snapshot for both statements. Enqueue first, before the
      // UPDATE changes the version, so the transaction commits both or neither.
      const records = recordsFromSavedNode({ ...node, public_ipv4: nextIPv4, public_ipv6: nextIPv6 });
      const info = JSON.stringify({ attempt: crypto.randomUUID(), records });
      enqueue = env.DB.prepare(
        `INSERT INTO node_events (id, node_id, type, info, created_at)
         SELECT ?, id, 'dns_pending', ?, ? FROM nodes WHERE ${guard}
         ON CONFLICT(id) DO UPDATE SET info = excluded.info, created_at = excluded.created_at`,
      ).bind(`dns_pending:${internalNodeID}`, info, now, ...expected);
    }
    const result = enqueue ? (await env.DB.batch([enqueue, update]))[1] : await update.run();
    changed = (result.meta?.changes ?? 0) > 0;
    const reread = await getAdminNode(env.DB, internalNodeID);
    if (!reread) return null;
    node = reread;
    if (changed) break;
    // A competing edit won. Recompute the report and DNS snapshot once.
  }

  let dns: NodeIPSyncResult["dns"];
  if (changed && credentials) {
    try {
      dns = await flushPendingDNS(env.DB, internalNodeID, credentials);
    } catch (error) {
      workerWarn("dns.sync_failed", { node: internalNodeID, error: error instanceof Error ? error.message : String(error) });
    }
  }
  return { node, changed, ...(dns ? { dns } : {}) };
}

type Credentials = { token: string; zoneID: string };

async function withNodeDNSLock<T>(db: SqlDatabase, id: string, write: (deadline: number) => Promise<T>): Promise<T | undefined> {
  const name = `node-dns:${id}`;
  const fence = await acquireTaskLock(db, name, 180);
  if (fence === null) return undefined;
  try {
    return await write(fence);
  } finally {
    await releaseTaskLock(db, name, fence);
  }
}

/** The scan only discovers work. Re-read the intent and node inside the lock. */
export async function retryPendingNodeDNS(env: Env): Promise<void> {
  if (!env.DB) return;
  const pending = await env.DB.prepare("SELECT node_id FROM node_events WHERE type = 'dns_pending'").all<{ node_id: string }>();
  if (!pending.results.length) return;
  const credentials = await dnsCredentials(env);
  if (!credentials) return;
  for (const row of pending.results) {
    try {
      await flushPendingDNS(env.DB, row.node_id, credentials);
    } catch (error) {
      workerWarn("dns.retry_failed", { node: row.node_id, error: error instanceof Error ? error.message : String(error) });
    }
  }
}

async function pendingNodeDNS(db: SqlDatabase, id: string) {
  const row = await db.prepare("SELECT info FROM node_events WHERE id = ? AND type = 'dns_pending'")
    .bind(`dns_pending:${id}`).first<{ info: string }>();
  if (!row) return null;
  // Legacy markers are plain arrays. Keep the original snapshot for validation
  // even if an explicit admin write has already covered some of its keys.
  const intent = JSON.parse(row.info);
  const records: DNSRecord[] = Array.isArray(intent) ? intent : intent.records;
  const keys: string[] = intent.keysToRetry ?? records.map(dnsRecordKey);
  return { info: row.info, records, keys };
}

async function clearPendingNodeDNS(db: SqlDatabase, id: string, info: string) {
  return db.prepare("DELETE FROM node_events WHERE id = ? AND info = ?").bind(`dns_pending:${id}`, info).run();
}

export async function syncManualNodeDNS(db: SqlDatabase, id: string, credentials: Credentials, desired: DNSRecord[]) {
  return withNodeDNSLock(db, id, async (deadline) => {
    const pending = await pendingNodeDNS(db, id);
    const written = [];
    for (const record of desired) {
      written.push(await upsertDNSRecord(credentials.token, credentials.zoneID, record, deadline));
    }
    if (!pending) return written;
    const covered = new Set(desired.map(dnsRecordKey));
    const keysToRetry = pending.keys.filter((key) => !covered.has(key));
    if (!keysToRetry.length) {
      await clearPendingNodeDNS(db, id, pending.info);
    } else if (keysToRetry.length < pending.keys.length) {
      const info = JSON.stringify({ attempt: crypto.randomUUID(), records: pending.records, keysToRetry });
      await db.prepare("UPDATE node_events SET info = ? WHERE id = ? AND info = ?")
        .bind(info, `dns_pending:${id}`, pending.info).run();
    }
    return written;
  });
}

async function flushPendingDNS(db: SqlDatabase, id: string, credentials: Credentials) {
  return withNodeDNSLock(db, id, async (deadline) => {
    let result: NodeIPSyncResult["dns"];
    // Pick up replacements that arrived during an in-flight write. Bound the
    // work per invocation; cron handles any remaining intent.
    for (let pass = 0; pass < 3; pass++) {
      const pending = await pendingNodeDNS(db, id);
      if (!pending) break;
      const node = await getAdminNode(db, id);
      const current = node && recordsFromSavedNode(node);
      if (current && JSON.stringify(current) === JSON.stringify(pending.records)) {
        const desired = current.filter((record) => pending.keys.includes(dnsRecordKey(record)));
        result = await writeNodeDNS(credentials, desired, null, deadline);
      }
      const removed = await clearPendingNodeDNS(db, id, pending.info);
      if (removed.meta?.changes) break;
    }
    return result;
  });
}

export async function upsertNodeWithDNS(db: SqlDatabase, input: NodeUpsert, credentials: Credentials) {
  // Reserve the ID for creates too, so a busy lock always means nothing was saved.
  const id = input.internal_id ?? crypto.randomUUID();
  const result = await withNodeDNSLock(db, id, async (deadline) => {
    const previous = input.internal_id ? await getAdminNode(db, id) : null;
    if (input.internal_id && !previous) throw new RequestError(404, "node_not_found");
    await upsertNode(db, { ...input, internal_id: id });
    const current = await getAdminNode(db, id);
    if (!current) throw new RequestError(404, "node_not_found");
    const dns = await writeNodeDNS(credentials, recordsFromSavedNode(current), previous, deadline);
    return { node: current, dns };
  });
  if (!result) throw new RequestError(409, "node_dns_busy");
  return result;
}

async function writeNodeDNS(credentials: Credentials, desired: ReturnType<typeof recordsFromSavedNode>, oldNode: PublicNode | null, deadline: number) {
  const records: Array<{ type: "A" | "AAAA"; name: string; content: string; action: string }> = [];
  for (const record of desired) {
    records.push(await upsertDNSRecord(credentials.token, credentials.zoneID, record, deadline) as { type: "A" | "AAAA"; name: string; content: string; action: string });
  }

  const desiredKeys = new Set(desired.map(dnsRecordKey));
  const stale = oldNode ? recordsFromSavedNode(oldNode).filter((record) => !desiredKeys.has(dnsRecordKey(record))) : [];
  const deleted: Array<{ type: "A" | "AAAA"; name: string; action: string }> = [];
  for (const record of stale) {
    deleted.push(...(await deleteDNSRecord(credentials.token, credentials.zoneID, record, deadline)) as Array<{ type: "A" | "AAAA"; name: string; action: string }>);
  }

  return { records, deleted };
}

function recordsFromSavedNode(node: Pick<PublicNode, "domain" | "domain_v4" | "domain_v6" | "public_ipv4" | "public_ipv6">): Array<{ type: "A" | "AAAA"; name: string; content: string }> {
  const records: Array<{ type: "A" | "AAAA"; name: string; content: string }> = [];
  if (node.public_ipv4) {
    records.push({ type: "A", name: node.domain, content: node.public_ipv4 });
    if (node.domain_v4) records.push({ type: "A", name: node.domain_v4, content: node.public_ipv4 });
  }
  if (node.public_ipv6) {
    records.push({ type: "AAAA", name: node.domain, content: node.public_ipv6 });
    if (node.domain_v6) records.push({ type: "AAAA", name: node.domain_v6, content: node.public_ipv6 });
  }
  return records;
}

function dnsRecordKey(record: Pick<DNSRecord, "type" | "name">): string {
  return `${record.type}:${record.name}`;
}

export async function dnsCredentials(env: Env): Promise<{ token: string; zoneID: string } | null> {
  const token = await getRuntimeSecret(env.DB, "CLOUDFLARE_DNSUPDATE_API_KEY");
  const zoneID = await getStringProjectSetting(env.DB, "CLOUDFLARE_ZONE_ID");
  if (!token || !zoneID) return null;
  return { token, zoneID };
}

function resolveReportedIP(current: string, reported: string | undefined, dynamicIP: boolean): string {
  const next = normalizeIP(reported);
  if (!next) return current;
  if (!current) return next;
  return dynamicIP && current !== next ? next : current;
}

function normalizeIP(value?: string): string {
  const trimmed = value?.trim() || "";
  if (!trimmed) return "";
  const normalized = trimmed.toLowerCase();
  return isValidNodeIP(normalized) ? normalized : "";
}

export function isValidNodeIP(value: string): boolean {
  return isIPAddress(value);
}
