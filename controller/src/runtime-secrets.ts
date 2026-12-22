import { ServiceConfigError } from "./config";
import type { SqlDatabase } from "./runtime";

export const RUNTIME_SECRET_DEFINITIONS = [
  { key: "LG_TOKEN_SIGN_JWK", label: "Token Signing JWK", can_generate: true, format: "signing_jwk" },
  { key: "LG_CONFIG_SIGN_JWK", label: "Config Signing JWK", can_generate: true, format: "signing_jwk" },
  { key: "LG_ADMIN_SIGN_JWK", label: "Admin Signing JWK", can_generate: true, format: "signing_jwk" },
  { key: "ACME_ACCOUNT_JWK", label: "ACME Account JWK", can_generate: true, format: "acme_jwk" },
  { key: "ACME_EAB_HMAC_KEY", label: "ACME EAB HMAC Key", can_generate: false, format: "string" },
  { key: "CLOUDFLARE_DNSUPDATE_API_KEY", label: "Cloudflare DNS Token", can_generate: false, format: "string" },
  { key: "HCAPTCHA_SECRET_KEY", label: "hCaptcha Secret Key", can_generate: false, format: "string" },
  { key: "RECAPTCHA_SECRET_KEY", label: "reCAPTCHA v2 Secret Key", can_generate: false, format: "string" },
  { key: "TURNSTILE_SECRET_KEY", label: "Turnstile Secret Key", can_generate: false, format: "string" },
] as const satisfies ReadonlyArray<{
  key: string;
  label: string;
  can_generate: boolean;
  format: "signing_jwk" | "acme_jwk" | "string";
}>;

export const RUNTIME_SECRET_KEYS = RUNTIME_SECRET_DEFINITIONS.map((definition) => definition.key);
export type RuntimeSecretKey = (typeof RUNTIME_SECRET_DEFINITIONS)[number]["key"];
export type RuntimeSecretSource = "d1" | "none";

export interface RuntimeSecretStatus {
  key: RuntimeSecretKey;
  label: string;
  configured: boolean;
  source: RuntimeSecretSource;
  curve?: "Ed25519" | "P-256" | "P-384";
  can_generate: boolean;
}

export interface RuntimeSecretReadResult {
  value?: string;
  /** True when the D1 query itself failed (infra error, distinct from "row not found"). */
  dbError?: boolean;
}

export async function readRuntimeSecretStrict(db: SqlDatabase | undefined, key: RuntimeSecretKey): Promise<RuntimeSecretReadResult> {
  if (!db) return {};
  try {
    const row = await db.prepare("SELECT value FROM runtime_secrets WHERE key = ?").bind(key).first<{ value: string }>();
    return { value: row?.value?.trim() || undefined };
  } catch {
    return { dbError: true };
  }
}

export async function getRuntimeSecret(db: SqlDatabase | undefined, key: RuntimeSecretKey): Promise<string | undefined> {
  return (await readRuntimeSecretStrict(db, key)).value;
}

export async function getRuntimeJWK(db: SqlDatabase | undefined, key: Extract<RuntimeSecretKey, "LG_TOKEN_SIGN_JWK" | "LG_CONFIG_SIGN_JWK" | "LG_ADMIN_SIGN_JWK">): Promise<JsonWebKey> {
  const value = await getRuntimeSecret(db, key);
  if (!value) throw new ServiceConfigError(key);
  return parseSigningJWK(value, key);
}

// Only return the public curve name, never the stored JWK or opaque secrets.
const statusSQL = `SELECT key, CASE WHEN key LIKE '%_JWK' AND json_valid(value)
  THEN json_extract(value, '$.crv') END AS curve FROM runtime_secrets`;
type SecretRow = { key: RuntimeSecretKey; curve?: string };

export async function listRuntimeSecretStatus(db: SqlDatabase | undefined): Promise<RuntimeSecretStatus[]> {
  const stored = new Map<RuntimeSecretKey, SecretRow>();
  if (db) {
    const rows = await db.prepare(statusSQL).all<SecretRow>();
    for (const row of rows.results) stored.set(row.key, row);
  }
  return RUNTIME_SECRET_DEFINITIONS.map(({ key }) => runtimeSecretStatusFromSource(key, stored.get(key)));
}

export async function runtimeSecretStatus(db: SqlDatabase | undefined, key: RuntimeSecretKey): Promise<RuntimeSecretStatus> {
  const row = await db?.prepare(`${statusSQL} WHERE key = ?`).bind(key).first<SecretRow>();
  return runtimeSecretStatusFromSource(key, row ?? undefined);
}

export async function setRuntimeSecret(db: SqlDatabase, key: RuntimeSecretKey, value: string): Promise<void> {
  const normalized = validateRuntimeSecretValue(key, value);
  const save = db
    .prepare(
      `INSERT INTO runtime_secrets (key, value, updated_at)
       VALUES (?, ?, ?)
       ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
    )
    .bind(key, normalized, Math.floor(Date.now() / 1000));
  if (definitionForKey(key)?.format === "signing_jwk") {
    // Keysets are part of the running configuration. Publish the revision
    // and key atomically so an agent cannot confirm a revision with old keys.
    const bump = db.prepare(
      `UPDATE nodes SET config_version = config_version + 1
       WHERE agent_public_key IS NOT NULL AND EXISTS (
         SELECT 1 FROM runtime_secrets WHERE key = ? AND value IS NOT ?
       )`,
    ).bind(key, normalized);
    await db.batch([bump, save]);
  } else {
    await save.run();
  }
}

export async function generateRuntimeSecretValue(key: RuntimeSecretKey): Promise<string> {
  const definition = definitionForKey(key);
  if (!definition?.can_generate) throw new Error("secret_not_generatable");
  return generateP384PrivateJWK();
}

export function validateRuntimeSecretValue(key: RuntimeSecretKey, value: string): string {
  const normalized = value.trim();
  if (!normalized) throw new Error("secret_value_required");
  const definition = definitionForKey(key);
  if (definition?.format === "signing_jwk") parseSigningJWK(normalized, key);
  if (definition?.format === "acme_jwk") parseAccountJWK(normalized, key);
  return normalized;
}

export function isRuntimeSecretKey(value: string): value is RuntimeSecretKey {
  return (RUNTIME_SECRET_KEYS as readonly string[]).includes(value);
}

function runtimeSecretStatusFromSource(key: RuntimeSecretKey, row?: SecretRow): RuntimeSecretStatus {
  const curve = row?.curve;
  const definition = definitionForKey(key);
  return {
    key,
    label: definition?.label ?? key,
    configured: Boolean(row),
    curve: curve === "P-384" || curve === "P-256" || curve === "Ed25519" ? curve : undefined,
    source: row ? "d1" : "none",
    can_generate: definition?.can_generate === true,
  };
}

function definitionForKey(key: RuntimeSecretKey) {
  return RUNTIME_SECRET_DEFINITIONS.find((definition) => definition.key === key);
}

function parseSigningJWK(value: string, setting: string): JsonWebKey {
  try {
    const jwk = JSON.parse(value) as JsonWebKey;
    if (jwk.kty === "EC" && jwk.crv === "P-384" && typeof jwk.d === "string" &&
        typeof jwk.x === "string" && typeof jwk.y === "string") return jwk;
    if (jwk.kty !== "OKP" || jwk.crv !== "Ed25519" || typeof jwk.d !== "string" || typeof jwk.x !== "string") {
      throw new Error("invalid_jwk");
    }
    return jwk;
  } catch {
    throw new ServiceConfigError(setting);
  }
}

async function generateP384PrivateJWK(): Promise<string> {
  const keyPair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-384" }, true, ["sign", "verify"]);
  const privateKey = "privateKey" in keyPair ? keyPair.privateKey : keyPair;
  const jwk = await crypto.subtle.exportKey("jwk", privateKey);
  return JSON.stringify({
    crv: "P-384",
    d: jwk.d,
    kty: "EC",
    x: jwk.x,
    y: jwk.y,
  });
}

function parseAccountJWK(value: string, setting: string): JsonWebKey {
  try {
    const jwk = JSON.parse(value) as JsonWebKey;
    if (jwk.kty !== "EC" || (jwk.crv !== "P-256" && jwk.crv !== "P-384") || typeof jwk.d !== "string" || typeof jwk.x !== "string" || typeof jwk.y !== "string") {
      throw new Error("invalid_jwk");
    }
    return jwk;
  } catch {
    throw new ServiceConfigError(setting);
  }
}
