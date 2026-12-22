import { DatabaseSync } from "node:sqlite";
import { afterEach, expect, it, vi } from "vitest";
import { wrapSqliteDatabase } from "./sqlite";
import { applyMigrations } from "../src/db-bootstrap";
import { upsertNode } from "../src/db";
import { generateRuntimeSecretValue, setRuntimeSecret } from "../src/runtime-secrets";
import { setProjectSetting } from "../src/project-settings";
import { bytesToBase64URL, publicKeyFromJWK } from "../src/signing";
import { migrateKeys, migrationPlan, publicOffer, redeployKeys } from "../src/key-migration";
import { ACMERequestError, describeACMEError, rolloverAccount } from "../src/acme";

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

function mockEABDirectory(oldX: string) {
  const ca = "https://acme.zerossl.com/v2/DV90/";
  const oldKid = ca + "account/old";
  const newKid = ca + "account/new";
  let oldActive = true;
  let newActive: string | null = null;
  let registrations = 0;
  let deactivations = 0;
  let keyChangeCalls = 0;
  let loseRegistrationResponse = false;
  const decode = (value: string) => JSON.parse(Buffer.from(value, "base64url").toString()) as Record<string, unknown>;
  const fetcher: typeof fetch = async (input, init) => {
    const url = String(input);
    if (!init?.method) {
      return Response.json({
        newNonce: ca + "nonce",
        newAccount: ca + "accounts",
        newOrder: ca + "order",
        keyChange: ca + "keyChange",
        meta: { externalAccountRequired: true },
      });
    }
    if (url === ca + "nonce") return new Response(null, { headers: { "replay-nonce": crypto.randomUUID() } });
    const body = JSON.parse(String(init.body)) as { protected: string; payload: string };
    const header = decode(body.protected);
    const payload = body.payload ? decode(body.payload) : {};
    if (url === ca + "keyChange") {
      keyChangeCalls += 1;
      return Response.json({ type: "urn:ietf:params:acme:error:serverInternal", detail: "Not yet implemented" }, { status: 500 });
    }
    if (url === ca + "accounts") {
      if (payload.onlyReturnExisting === true) {
        const jwk = header.jwk as Record<string, unknown>;
        if (oldActive && jwk.x === oldX) return Response.json({}, { headers: { location: oldKid } });
        if (newActive && jwk.x === newActive) return Response.json({}, { headers: { location: newKid } });
        return Response.json({ type: "urn:ietf:params:acme:error:accountDoesNotExist" }, { status: 400 });
      }
      expect(header.jwk).toMatchObject({ crv: "P-384" });
      expect(payload).toMatchObject({
        termsOfServiceAgreed: true,
        contact: ["mailto:admin@example.test"],
      });
      expect(payload.externalAccountBinding).toBeTruthy();
      registrations += 1;
      newActive = String((header.jwk as Record<string, unknown>).x);
      if (loseRegistrationResponse) {
        loseRegistrationResponse = false;
        throw new Error("response_lost");
      }
      return Response.json({}, { status: 201, headers: { location: newKid } });
    }
    if (url === oldKid) {
      expect(header).toMatchObject({ alg: "ES256", kid: oldKid });
      expect(payload).toEqual({ status: "deactivated" });
      oldActive = false;
      deactivations += 1;
      return Response.json({});
    }
    throw new Error(`unexpected request: ${url}`);
  };
  return {
    ca, oldKid, newKid, fetcher,
    stats: () => ({ oldActive, newActive, registrations, deactivations, keyChangeCalls }),
    loseNextRegistrationResponse: () => { loseRegistrationResponse = true; },
  };
}

async function seedACMEAccount(db: Awaited<ReturnType<typeof database>>) {
  const old = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const jwk = await crypto.subtle.exportKey("jwk", old.privateKey);
  const value = JSON.stringify(jwk);
  await setRuntimeSecret(db, "ACME_ACCOUNT_JWK", value);
  await setProjectSetting(db, "ACME_PROVIDER", "zerossl");
  await setProjectSetting(db, "ACME_ACCOUNT_EMAIL", "admin@example.test");
  await setProjectSetting(db, "ACME_EAB_KEY_ID", "eab-kid");
  await setRuntimeSecret(db, "ACME_EAB_HMAC_KEY", "eab-hmac");
  return { jwk, value };
}

it("re-registers an ACME account and recovers a staged keyChange candidate", async () => {
  const db = await database();
  const { jwk, value } = await seedACMEAccount(db);
  const mock = mockEABDirectory(jwk.x!);
  await setProjectSetting(db, "ACME_DIRECTORY_URL", mock.ca);
  const candidateKey = await generateRuntimeSecretValue("ACME_ACCOUNT_JWK");
  const candidate = JSON.parse(candidateKey) as JsonWebKey;
  await db.prepare("INSERT INTO runtime_secrets (key, value, updated_at) VALUES (?, ?, ?)")
    .bind("_acme_rollover", JSON.stringify({
      url: mock.ca + "keyChange",
      kid: mock.oldKid,
      oldX: jwk.x,
      key: candidateKey,
    }), Math.floor(Date.now() / 1000)).run();

  expect(await rolloverAccount({ DB: db }, mock.fetcher)).toEqual({
    status: "applied",
    mode: "reregister",
    old_account_deactivated: true,
  });
  expect(mock.stats()).toMatchObject({ registrations: 1, deactivations: 1, keyChangeCalls: 0 });
  expect(await db.prepare("SELECT key FROM runtime_secrets WHERE key='_acme_rollover'").first()).toBeNull();
  const row = await db.prepare("SELECT value FROM runtime_secrets WHERE key='ACME_ACCOUNT_JWK'").first<{ value: string }>();
  expect(JSON.parse(row!.value)).toMatchObject({ crv: "P-384", x: candidate.x });
  expect(await db.prepare("SELECT value_json FROM project_settings WHERE key='ACME_EAB_KEY_ID'").first()).toEqual({ value_json: JSON.stringify("eab-kid") });
  expect(JSON.parse(row!.value)).not.toEqual(JSON.parse(value));
});

it("recovers a lost account registration response without creating a second account", async () => {
  const db = await database();
  const { jwk } = await seedACMEAccount(db);
  const mock = mockEABDirectory(jwk.x!);
  await setProjectSetting(db, "ACME_DIRECTORY_URL", mock.ca);
  mock.loseNextRegistrationResponse();
  await expect(rolloverAccount({ DB: db }, mock.fetcher)).rejects.toThrow("response_lost");
  expect(mock.stats().registrations).toBe(1);
  expect(await db.prepare("SELECT key FROM runtime_secrets WHERE key='_acme_rollover'").first()).not.toBeNull();
  expect(await rolloverAccount({ DB: db }, mock.fetcher)).toMatchObject({ status: "applied", mode: "reregister" });
  expect(mock.stats()).toMatchObject({ registrations: 1, deactivations: 1, keyChangeCalls: 0 });
  expect(await db.prepare("SELECT key FROM runtime_secrets WHERE key='_acme_rollover'").first()).toBeNull();
});

it("requires saved EAB credentials before registering a replacement account", async () => {
  const db = await database();
  const old = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  await setRuntimeSecret(db, "ACME_ACCOUNT_JWK", JSON.stringify(await crypto.subtle.exportKey("jwk", old.privateKey)));
  await setProjectSetting(db, "ACME_PROVIDER", "zerossl");
  await setProjectSetting(db, "ACME_DIRECTORY_URL", "https://acme.zerossl.com/v2/DV90/");
  const fetcher: typeof fetch = async (_input, init) => {
    if (!init?.method) return Response.json({
      newNonce: "https://acme.zerossl.com/v2/DV90/nonce",
      newAccount: "https://acme.zerossl.com/v2/DV90/accounts",
      newOrder: "https://acme.zerossl.com/v2/DV90/order",
      meta: { externalAccountRequired: true },
    });
    throw new Error("unexpected request before EAB check");
  };
  const result = await rolloverAccount({ DB: db }, fetcher);
  expect(result).toMatchObject({ status: "eab_required" });
  expect(result.reason).toContain("ACME_EAB_KEY_ID");
  expect(result.reason).toContain("ACME_EAB_HMAC_KEY");
  expect(await db.prepare("SELECT key FROM runtime_secrets WHERE key='_acme_rollover'").first()).toBeNull();
});

it("reports the real CA response for administrator diagnostics", () => {
  const problem = { type: "urn:ietf:params:acme:error:serverInternal", detail: "Not yet implemented", status: 500 };
  const info = describeACMEError(new ACMERequestError("acme_request_failed:500", {
    status: 500,
    url: "https://acme.zerossl.com/v2/DV90/keyChange",
    method: "POST",
    responseBody: JSON.stringify(problem),
    problem,
  }));
  expect(info.message).toContain("urn:ietf:params:acme:error:serverInternal");
  expect(info.message).toContain("Not yet implemented");
  expect(info.response).toContain("Not yet implemented");
});
