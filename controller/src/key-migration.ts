import type { Env } from "./config";
import type { SqlDatabase } from "./runtime";
import { signedAgentRequest } from "./admin";
import { triggerNodeSync } from "./node-trigger";
import { nodeOrigin } from "./node-transport";
import { syncManagedCertificateToNode } from "./certificates";
import { generateRuntimeSecretValue, getRuntimeJWK } from "./runtime-secrets";
import { base64URLToBytes, kidFromJWK, publicKeyFromJWK, sha256Hex, validateSigningPublicKey, verifyBytes } from "./signing";
import { validateEncryptionPublicKey } from "./certificate-encryption";
import { acquireTaskLock, releaseTaskLock } from "./task-lock";

const roles = [
  ["LG_ADMIN_SIGN_JWK", "admin_verify"],
  ["LG_CONFIG_SIGN_JWK", "config_verify"],
  ["LG_TOKEN_SIGN_JWK", "token_verify"],
] as const;
interface Target {
  id: string; name: string; domain: string; port: number;
  identity: string; recipient: string; revision: number; applied: number | null;
}
interface Proof { identity: string; recipient: string; proof?: string }
const offerKey = "_p384_public_offer";

async function snapshot(db: SqlDatabase) {
  const nodes = (await db.prepare(
    `SELECT id, COALESCE(slug,id) AS name, domain, port, agent_public_key AS identity,
      agent_encryption_public_key AS recipient, config_version AS revision, config_applied_version AS applied
     FROM nodes WHERE agent_public_key IS NOT NULL ORDER BY id`,
  ).all<Target>()).results;
  const signers = await Promise.all(roles.map(async ([key, use]) => {
    const current = await getRuntimeJWK(db, key);
    return { key, use, current, legacy: current.crv === "Ed25519" };
  }));
  const digest = await sha256Hex(JSON.stringify([nodes, signers.map(s => publicKeyFromJWK(s.current))]));
  return { nodes, signers, digest };
}

export async function migrationPlan(db: SqlDatabase) {
  const { nodes, signers, digest } = await snapshot(db);
  return {
    accountPending: !!await db.prepare("SELECT key FROM runtime_secrets WHERE key = ?").bind("_acme_rollover").first(),
    digest, keys: signers.filter(s => s.legacy).map(s => s.key),
    nodes: nodes.map(n => ({ name: n.name, legacy: n.identity.length !== 130 || n.recipient?.length !== 130,
      pending: n.applied !== n.revision })),
  };
}

export async function publicOffer(db: SqlDatabase, id: string, challenge: string) {
  const row = await db.prepare(
    `SELECT value FROM runtime_secrets WHERE key = ? AND updated_at > ?`,
  ).bind(offerKey, Math.floor(Date.now()/1000)-120).first<{ value: string }>();
  if (!row) return null;
  const offer = JSON.parse(row.value);
  const target = offer.nodes.find((n: Target) => n.id === id);
  if (!target || offer.challenge !== challenge) return null;
  return { keys: offer.keys, identity: target.identity, recipient: target.recipient };
}

async function prepare(db: SqlDatabase, node: Target, challenge: string): Promise<Proof> {
  const path = "/_lg/control/keys/prepare";
  const req = await signedAgentRequest(db, { method: "POST", nodeID: node.id,
    url: nodeOrigin(node.domain, node.port) + path, path, body: JSON.stringify({ challenge }) });
  const response = await fetch(req, { redirect: "error", signal: AbortSignal.timeout(15000) });
  if (!response.ok) throw new Error("agent_unavailable");
  const { identity, recipient, proof } = await response.json() as Proof;
  if (identity?.length !== 130 || recipient?.length !== 130 ||
      !await validateSigningPublicKey(identity) || !await validateEncryptionPublicKey(recipient)) {
    throw new Error("invalid_agent_keys");
  }
  if (identity !== node.identity || recipient !== node.recipient) {
    const message = new TextEncoder().encode(["hlg-migrate-v1", challenge, node.id, identity, recipient].join("\n"));
    if (!proof || node.identity.length !== 43 || !await verifyBytes(message, base64URLToBytes(proof),
      { kty: "OKP", crv: "Ed25519", x: node.identity })) throw new Error("identity_mismatch");
  }
  return { identity, recipient };
}

export async function migrateKeys(env: Env, expected: string) {
  const db = env.DB!;
  const fence = await acquireTaskLock(db, "p384-migration", 180);
  if (!fence) return { status: "busy" };
  let offer = "";
  try {
    const { nodes, signers, digest } = await snapshot(db);
    if (digest !== expected) return { status: "changed" };
    const pending = nodes.filter(n => n.applied !== n.revision).map(n => n.name);
    if (pending.length) return { status: "blocked", pending };
    if (!signers.some(s => s.legacy) && nodes.every(n => n.identity.length === 130 && n.recipient?.length === 130)) {
      return { status: "current" };
    }
    const challenge = crypto.randomUUID();
    const candidates = await Promise.all(signers.map(async s => {
      const jwk = s.legacy ? JSON.parse(await generateRuntimeSecretValue(s.key)) as JsonWebKey : s.current;
      return { ...s, jwk, public: { kid: await kidFromJWK(jwk), use: s.use, alg: "ES384", public_key: publicKeyFromJWK(jwk) } };
    }));
    // Only public keys are staged. Uncommitted signing keys never leave this request.
    offer = JSON.stringify({ challenge, nodes, keys: candidates.map(c => c.public) });
    const now = Math.floor(Date.now()/1000);
    await db.prepare("INSERT OR REPLACE INTO runtime_secrets (key,value,updated_at) VALUES (?,?,?)")
      .bind(offerKey, offer, now).run();
    const prepared = await Promise.all(nodes.map(n => prepare(db,n,challenge).catch(() => null)));
    if (prepared.includes(null)) return { status: "blocked", pending: nodes.filter((_,i) => !prepared[i]).map(n => n.name) };
    if ((await snapshot(db)).digest !== expected || Date.now()/1000 >= fence) return { status: "changed" };

    // The first statement arms the batch only if the same nodes, revisions
    // and public keys are still enrolled. Every write shares this guard.
    const armed = "EXISTS (SELECT 1 FROM runtime_secrets WHERE key = ? AND value = ? AND updated_at = 0)";
    const unchanged = signers.map(() => `EXISTS (SELECT 1 FROM runtime_secrets WHERE key = ?
      AND json_extract(value,'$.x') IS ? AND json_extract(value,'$.y') IS ?)`).join(" AND ");
    const arm = db.prepare(`UPDATE runtime_secrets SET updated_at = 0 WHERE key = ? AND value = ?
      AND (SELECT COUNT(*) FROM nodes WHERE agent_public_key IS NOT NULL) = ?
      AND NOT EXISTS (SELECT 1 FROM json_each(?, '$.nodes') j LEFT JOIN nodes n ON n.id = json_extract(j.value,'$.id')
        WHERE n.id IS NULL OR n.config_version IS NOT json_extract(j.value,'$.revision')
        OR n.config_applied_version IS NOT n.config_version
        OR n.agent_public_key IS NOT json_extract(j.value,'$.identity')
        OR n.agent_encryption_public_key IS NOT json_extract(j.value,'$.recipient'))
      AND ${unchanged}`).bind(offerKey, offer, nodes.length, offer,
        ...signers.flatMap(s => [s.key, s.current.x!, s.current.y ?? null]));
    const result = await db.batch([arm,
      ...candidates.filter(s => s.legacy).map(s => db.prepare(
        `UPDATE runtime_secrets SET value = ?, updated_at = ? WHERE key = ? AND ${armed}`,
      ).bind(JSON.stringify(s.jwk), now, s.key, offerKey, offer)),
      ...nodes.map((n,i) => db.prepare(
        `UPDATE nodes SET agent_public_key = ?, agent_encryption_public_key = ?, config_version = config_version + 1
          WHERE id = ? AND ${armed}`,
      ).bind(prepared[i]!.identity, prepared[i]!.recipient, n.id, offerKey, offer)),
      db.prepare("DELETE FROM runtime_secrets WHERE key = ? AND value = ?").bind(offerKey,offer),
    ]);
    if (!result[0].meta?.changes) return { status: "changed" };
    offer = "";
    return await redeployKeys(env, nodes);
  } finally {
    if (offer) await db.prepare("DELETE FROM runtime_secrets WHERE key = ? AND value = ?").bind(offerKey,offer).run();
    await releaseTaskLock(db,"p384-migration",fence);
  }
}

export async function redeployKeys(env: Env, targets?: Target[]) {
  const db = env.DB!;
  const nodes = targets ?? (await snapshot(db)).nodes;
  const delivered = await Promise.all(nodes.map(async n => {
    const cert = await syncManagedCertificateToNode(env,n.id).catch(() => null);
    const reload = await triggerNodeSync(env,n);
    if (!reload.ok || !cert) return false;
    if (!cert.synced) return cert.reason === "certificate_not_found";
    const latest = await db.prepare(
      "SELECT status FROM node_certificate_bundles WHERE node_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 1",
    ).bind(n.id).first<{ status: string }>();
    return latest?.status === "synced";
  }));
  const after = (await snapshot(db)).nodes;
  const pending = nodes.filter((n,i) => !delivered[i] || !after.some(a => a.id === n.id && a.applied === a.revision));
  return { status: pending.length ? "delivery_pending" : "applied", pending: pending.map(n => n.name) };
}
