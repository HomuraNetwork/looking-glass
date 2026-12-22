import { DatabaseSync } from "node:sqlite";
import { afterEach, expect, it, vi } from "vitest";
import { wrapSqliteDatabase } from "./sqlite";
import { applyMigrations } from "../src/db-bootstrap";
import { upsertNode } from "../src/db";
import { generateRuntimeSecretValue, setRuntimeSecret } from "../src/runtime-secrets";
import { bytesToBase64URL, publicKeyFromJWK } from "../src/signing";
import { migrateKeys, migrationPlan, publicOffer, redeployKeys } from "../src/key-migration";
import { rolloverAccount } from "../src/acme";

afterEach(() => { vi.unstubAllGlobals(); });

async function database() {
  const db = wrapSqliteDatabase(new DatabaseSync(":memory:"));
  await applyMigrations(db);
  return db;
}

it("requires every proof, switches one revision and retries only delivery", async () => {
  const db = await database();
  const keys = ["LG_CONFIG_SIGN_JWK", "LG_ADMIN_SIGN_JWK", "LG_TOKEN_SIGN_JWK"] as const;
  const legacy = async () => crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]) as Promise<CryptoKeyPair>;
  for (const key of keys) {
    await setRuntimeSecret(db, key, JSON.stringify(await crypto.subtle.exportKey("jwk", (await legacy()).privateKey)));
  }
  const agent = await legacy();
  const old = (await crypto.subtle.exportKey("jwk", agent.publicKey)).x!;
  const next = async () => publicKeyFromJWK(JSON.parse(await generateRuntimeSecretValue(keys[0])));
  const identity = await next(), recipient = await next();
  const ids = new Map<string,string>();
  for (const id of ["west", "east"]) {
    const domain = id + ".example.org";
    const node = await upsertNode(db, { id, domain, display_name: id, features: ["ping"] });
    ids.set(domain, node.internal_id);
    await db.prepare("UPDATE nodes SET agent_public_key=?, agent_encryption_public_key=?, config_applied_version=config_version WHERE id=?")
      .bind(old, "old-recipient", node.internal_id).run();
  }
  let invalid = true, ack = false, prepares = 0;
  const prepareRedirects: Array<RequestRedirect | undefined> = [];
  vi.stubGlobal("fetch", async (req: Request, init?: RequestInit) => {
    const url = new URL(req.url);
    const id = ids.get(url.hostname)!;
    if (url.pathname === "/_lg/control/keys/prepare") {
      prepares++;
      prepareRedirects.push(init?.redirect);
      const { challenge } = await req.json() as { challenge: string };
      const offer = await publicOffer(db, id, challenge);
      expect(offer?.keys).toHaveLength(3);
      expect(JSON.stringify(offer)).not.toContain('"d":');
      const message = ["hlg-migrate-v1", challenge, id, identity, recipient].join("\n");
      const proof = bytesToBase64URL(new Uint8Array(await crypto.subtle.sign("Ed25519", agent.privateKey,
        new TextEncoder().encode(invalid && url.hostname.startsWith("east") ? "stale" : message))));
      return Response.json({ identity, recipient, proof });
    }
    if (url.pathname !== "/_lg/control/cert/reload") throw new Error("unexpected request");
    if (ack) await db.prepare("UPDATE nodes SET config_applied_version=config_version WHERE id=?").bind(id).run();
    return Response.json({});
  });
  const plan = await migrationPlan(db);
  expect(await migrateKeys({ DB: db }, "stale")).toEqual({ status: "changed" });
  expect(await migrateKeys({ DB: db }, plan.digest)).toMatchObject({ status: "blocked", pending: ["east"] });
  expect(await migrationPlan(db)).toEqual(plan);
  invalid = false;
  expect(await migrateKeys({ DB: db }, plan.digest)).toMatchObject({ status: "delivery_pending" });
  const current = await migrationPlan(db);
  expect(current.keys).toEqual([]);
  expect(current.nodes.every(n => !n.legacy && n.pending)).toBe(true);
  ack = true;
  expect(await redeployKeys({ DB: db })).toMatchObject({ status: "applied" });
  expect(await migrateKeys({ DB: db }, (await migrationPlan(db)).digest)).toEqual({ status: "current" });
  expect(prepares).toBe(4);
  expect(prepareRedirects.length).toBeGreaterThan(0);
  expect(prepareRedirects.every((redirect) => redirect === "error")).toBe(true);
  expect(await db.prepare("SELECT DISTINCT config_version FROM nodes").all().then(r => r.results)).toEqual([{ config_version: 2 }]);
});

it.each(["timeout", "rejected"])("handles ACME keyChange %s without a second registration", async outcome => {
  const db = await database();
  const old = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const jwk = await crypto.subtle.exportKey("jwk", old.privateKey);
  await setRuntimeSecret(db, "ACME_ACCOUNT_JWK", JSON.stringify(jwk));
  const ca = "https://ca.example.org/";
  const kid = ca + "account/1";
  let changes = 0, active = jwk.x;
  const decode = (s: string) => JSON.parse(Buffer.from(s, "base64url").toString());
  const fetcher: typeof fetch = async (input, init) => {
    if (!init?.method) return Response.json({ newNonce: ca+"nonce", newAccount: ca+"accounts", keyChange: ca+"change",
      meta: { externalAccountRequired: true } });
    if (String(input) === ca+"nonce") return new Response(null, { headers: { "replay-nonce": crypto.randomUUID() } });
    const body = JSON.parse(String(init.body));
    const header = decode(body.protected), payload = decode(body.payload);
    if (String(input) === ca+"accounts") {
      expect(payload).toEqual({ onlyReturnExisting: true });
      if (header.jwk.x !== active) return Response.json({ type: "urn:ietf:params:acme:error:accountDoesNotExist" }, { status: 400 });
      return Response.json({}, { headers: { location: kid } });
    }
    expect(String(input)).toBe(ca+"change");
    expect(header).toMatchObject({ alg: "ES256", kid });
    expect(decode(payload.payload)).toMatchObject({ account: kid, oldKey: { x: jwk.x } });
    const inner = decode(payload.protected);
    expect(inner).toMatchObject({ alg: "ES384", url: ca+"change", jwk: { crv: "P-384" } });
    expect(inner.nonce).toBeUndefined();
    expect(inner.jwk.d).toBeUndefined();
    changes++;
    if (outcome === "rejected") return Response.json({}, { status: 400 });
    active = inner.jwk.x;
    throw new Error("response_lost");
  };
  if (outcome === "timeout") {
    await expect(rolloverAccount({ DB: db }, fetcher)).rejects.toThrow("response_lost");
    expect(await rolloverAccount({ DB: db }, fetcher)).toEqual({ status: "applied" });
  } else {
    expect(await rolloverAccount({ DB: db }, fetcher)).toEqual({ status: "account_rejected" });
  }
  expect(changes).toBe(1);
  expect(await db.prepare("SELECT key FROM runtime_secrets WHERE key='_acme_rollover'").first()).toBeNull();
  const row = await db.prepare("SELECT value FROM runtime_secrets WHERE key='ACME_ACCOUNT_JWK'").first<{value:string}>();
  expect(JSON.parse(row!.value).x).toBe(active);
});
