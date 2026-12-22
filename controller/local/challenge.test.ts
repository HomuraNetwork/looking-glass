import { DatabaseSync } from "node:sqlite";
import { afterEach, expect, it, vi } from "vitest";
import { wrapSqliteDatabase } from "./sqlite";
import { applyMigrations } from "../src/db-bootstrap";
import { createChallengeVerifier, publicChallenge } from "../src/challenge";
import { setProjectSetting } from "../src/project-settings";
import { setRuntimeSecret } from "../src/runtime-secrets";

afterEach(() => { vi.unstubAllGlobals(); });
const request = new Request("https://lg.example.org/api/jobs/live-session", { headers: { "cf-connecting-ip": "192.0.2.1" } });
const input = { request, token: "proof-1" };

it.each([
  ["recaptcha", "RECAPTCHA", "https://www.google.com/recaptcha/api/siteverify"],
  ["hcaptcha", "HCAPTCHA", "https://api.hcaptcha.com/siteverify"],
] as const)("verifies %s using only the selected credentials", async (provider, prefix, url) => {
  const db = wrapSqliteDatabase(new DatabaseSync(":memory:"));
  await applyMigrations(db);
  await setRuntimeSecret(db, "TURNSTILE_SECRET_KEY", "unused");
  await setProjectSetting(db, "CHALLENGE_PROVIDER", provider);
  const verifier = createChallengeVerifier(db);
  const remote = vi.fn<typeof fetch>();
  vi.stubGlobal("fetch", remote);
  expect((await verifier.verify(input)).status).toBe("unavailable");
  await setProjectSetting(db, `${prefix}_SITE_KEY`, "site");
  await setRuntimeSecret(db, `${prefix}_SECRET_KEY`, "chosen&value");
  expect(await publicChallenge(db)).toEqual({ provider, site_key: "site", required: true });
  expect((await verifier.verify({ request })).status).toBe("required");
  expect(remote).not.toHaveBeenCalled();
  const valid = { success: true, hostname: "lg.example.org", challenge_ts: new Date().toISOString() };
  remote.mockResolvedValueOnce(Response.json(valid));
  expect(await verifier.verify(input)).toEqual({ provider, status: "success" });
  const [endpoint, options] = remote.mock.calls[0];
  expect(endpoint).toBe(url);
  expect(options?.method).toBe("POST");
  expect(Object.fromEntries(options?.body as URLSearchParams)).toEqual({
    secret: "chosen&value", response: "proof-1", remoteip: "192.0.2.1",
    ...(provider === "hcaptcha" ? { sitekey: "site" } : {}),
  });
  for (const bad of [{ hostname: "wrong.org" }, { challenge_ts: new Date(Date.now()-121000).toISOString() }, { success: false }]) {
    remote.mockResolvedValueOnce(Response.json({ ...valid, ...bad }));
    expect((await verifier.verify(input)).status).toBe("invalid");
  }
  remote.mockResolvedValueOnce(new Response("bad upstream"));
  expect((await verifier.verify(input)).status).toBe("error");
});

it("allows unconfigured installs but never disables challenges on a settings read failure", async () => {
  const raw = new DatabaseSync(":memory:");
  const db = wrapSqliteDatabase(raw);
  await applyMigrations(db);
  const verifier = createChallengeVerifier(db);
  expect((await verifier.verify({ request })).status).toBe("success");
  await expect(setProjectSetting(db, "CHALLENGE_PROVIDER", "unknown")).rejects.toThrow();
  raw.close();
  expect((await verifier.verify({ request })).status).toBe("error");
});
