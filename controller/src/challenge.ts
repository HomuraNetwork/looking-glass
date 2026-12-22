import { clientIP } from "./http";
import { readRuntimeSecretStrict } from "./runtime-secrets";
import type { SqlDatabase } from "./runtime";

const providers = {
  turnstile: { prefix: "TURNSTILE", url: "https://challenges.cloudflare.com/turnstile/v0/siteverify" },
  hcaptcha: { prefix: "HCAPTCHA", url: "https://api.hcaptcha.com/siteverify" },
  recaptcha: { prefix: "RECAPTCHA", url: "https://www.google.com/recaptcha/api/siteverify" },
} as const;
type Provider = keyof typeof providers;
export type ChallengeStatus = "success" | "required" | "invalid" | "unavailable" | "error";
export interface ChallengeResult {
  status: ChallengeStatus;
  provider: Provider;
  detail?: string;
}
export interface ChallengeVerifier {
  verify(input: { token?: string; request: Request; idempotencyKey?: string }): Promise<ChallengeResult>;
}

// A failed settings read must not fall back to a different provider or disable protection.
async function settings(db: SqlDatabase | undefined) {
  async function read(key: string): Promise<unknown> {
    const row = await db?.prepare("SELECT value_json FROM project_settings WHERE key = ?")
      .bind(key).first<{ value_json: string }>();
    return row ? JSON.parse(row.value_json) : undefined;
  }
  const selected = await read("CHALLENGE_PROVIDER");
  const provider = selected === undefined ? "turnstile" : selected;
  if (provider !== "turnstile" && provider !== "hcaptcha" && provider !== "recaptcha") throw new Error("invalid_provider");
  const prefix = providers[provider].prefix;
  const [site, secret, enforced] = await Promise.all([
    read(prefix + "_SITE_KEY"),
    readRuntimeSecretStrict(db, `${prefix}_SECRET_KEY`),
    provider === "turnstile" && read("TURNSTILE_ENFORCED"),
  ]);
  const siteKey = typeof site === "string" ? site.trim() : "";
  const required = !!(selected || enforced || secret.value || secret.dbError);
  return { provider: provider as Provider, siteKey, secret, required };
}

export async function publicChallenge(db: SqlDatabase) {
  const { provider, siteKey, required } = await settings(db);
  return { provider, site_key: siteKey, required };
}

export function challengeError(status: ChallengeStatus, provider: Provider = "turnstile"): string {
  return provider + "_" + (status === "success" ? "error" : status);
}

export function challengeStatusCode(status: ChallengeStatus): number {
  if (status === "required" || status === "invalid") return 403;
  return status === "unavailable" ? 503 : 502;
}

export function createChallengeVerifier(db: SqlDatabase | undefined): ChallengeVerifier {
  return { async verify(input) {
    const config = await settings(db).catch(() => null);
    if (!config) return { status: "error", provider: "turnstile", detail: "settings_read_failed" };
    const { provider, secret, siteKey, required } = config;
    if (secret.dbError) return { status: "error", provider, detail: "secret_read_failed" };
    if (!required) return { status: "success", provider };
    if (!secret.value || (provider !== "turnstile" && !siteKey)) return { status: "unavailable", provider };
    const token = typeof input.token === "string" ? input.token.trim() : "";
    if (!token) return { status: "required", provider };

    const body = new URLSearchParams({ secret: secret.value, response: token, remoteip: clientIP(input.request) });
    if (provider === "turnstile") body.set("idempotency_key", input.idempotencyKey || crypto.randomUUID());
    if (provider === "hcaptcha") body.set("sitekey", siteKey);
    try {
      const response = await fetch(providers[provider].url, {
        method: "POST", body, redirect: "error", signal: AbortSignal.timeout(5000),
      });
      if (!response.ok) return { status: "error", provider, detail: "siteverify_http_" + response.status };
      const result = await response.json() as { success?: boolean; hostname?: string; challenge_ts?: string };
      if (typeof result?.success !== "boolean") return { status: "error", provider, detail: "bad_response" };
      if (!result.success) return { status: "invalid", provider, detail: "siteverify_rejected" };
      if (result.hostname?.toLowerCase() !== new URL(input.request.url).hostname.toLowerCase()) {
        return { status: "invalid", provider, detail: "hostname_mismatch" };
      }
      const age = Date.now() - Date.parse(result.challenge_ts || "");
      if (!Number.isFinite(age) || age < -60_000 || age > (provider === "turnstile" ? 300_000 : 120_000)) {
        return { status: "invalid", provider, detail: "challenge_timestamp_invalid" };
      }
      return { status: "success", provider };
    } catch {
      return { status: "error", provider, detail: "siteverify_fetch_failed" };
    }
  } };
}
