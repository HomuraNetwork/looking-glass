import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { DatabaseSync } from "node:sqlite";
import { afterEach, expect, it, vi } from "vitest";
import { wrapSqliteDatabase } from "./sqlite";
import { applyMigrations } from "../src/db-bootstrap";
import { createChallengeVerifier } from "../src/challenge";
import { setProjectSetting } from "../src/project-settings";
import { setRuntimeSecret } from "../src/runtime-secrets";

const workerRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");

afterEach(() => { vi.unstubAllGlobals(); });

/** Render the real wrangler.template.jsonc with the production config writer. */
function renderWorkerConfig(): Record<string, unknown> {
  const dir = mkdtempSync(join(tmpdir(), "lg-worker-config-"));
  writeFileSync(
    join(dir, "wrangler.template.jsonc"),
    readFileSync(join(workerRoot, "wrangler.template.jsonc"), "utf8"),
  );
  execFileSync("cp", ["-r", join(workerRoot, "scripts"), join(workerRoot, "shared"), dir], {
    cwd: dir,
    env: process.env,
  });
  const env: Record<string, string | undefined> = {
    ...process.env,
    WORKER_NAME: "test-worker",
    D1_NAME: "test-db",
    D1_DATABASE_ID: "00000000-0000-0000-0000-000000000000",
  };
  delete env.WORKER_CRONS;
  execFileSync(process.execPath, [join(dir, "scripts", "write-wrangler-config.mjs")], { cwd: dir, env });
  return parseJSONC(readFileSync(join(dir, "wrangler.jsonc"), "utf8")) as Record<string, unknown>;
}

function parseJSONC(source: string): unknown {
  let out = "";
  let inString = false;
  let escaped = false;
  for (let index = 0; index < source.length; index++) {
    const char = source[index];
    const next = source[index + 1];
    if (inString) {
      out += char;
      if (escaped) escaped = false;
      else if (char === "\\") escaped = true;
      else if (char === "\"") inString = false;
      continue;
    }
    if (char === "\"") {
      inString = true;
      out += char;
      continue;
    }
    if (char === "/" && next === "/") {
      while (index < source.length && source[index] !== "\n") index++;
      out += "\n";
      continue;
    }
    if (char === "/" && next === "*") {
      index += 2;
      while (index < source.length && !(source[index] === "*" && source[index + 1] === "/")) index++;
      index++;
      continue;
    }
    out += char;
  }
  return JSON.parse(out);
}

it("enables fetch_redirect_error in the real generated Worker config", () => {
  const config = renderWorkerConfig();
  expect(config.compatibility_flags).toContain("fetch_redirect_error");
});

it("verifies a mock challenge service under the generated Worker redirect policy", async () => {
  const config = renderWorkerConfig();
  const flags = Array.isArray(config.compatibility_flags) ? config.compatibility_flags : [];
  const db = wrapSqliteDatabase(new DatabaseSync(":memory:"));
  await applyMigrations(db);
  await setProjectSetting(db, "CHALLENGE_PROVIDER", "hcaptcha");
  await setProjectSetting(db, "HCAPTCHA_SITE_KEY", "site");
  await setRuntimeSecret(db, "HCAPTCHA_SECRET_KEY", "secret");

  const remote = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
    // Workers rejects redirect: "error" before sending the request unless
    // fetch_redirect_error is enabled (the default for compatibility dates
    // before 2026-12-22).
    if (init?.redirect === "error" && !flags.includes("fetch_redirect_error")) {
      throw new TypeError("redirect mode 'error' is not supported without fetch_redirect_error");
    }
    return Response.json({
      success: true,
      hostname: "lg.example.org",
      challenge_ts: new Date().toISOString(),
    });
  });
  vi.stubGlobal("fetch", remote);

  const verifier = createChallengeVerifier(db);
  const request = new Request("https://lg.example.org/api/token/download", {
    headers: { "cf-connecting-ip": "192.0.2.1" },
  });
  expect(await verifier.verify({ request, token: "proof-1" })).toEqual({ provider: "hcaptcha", status: "success" });
  expect(remote).toHaveBeenCalledTimes(1);
  expect(remote.mock.calls[0][1]).toMatchObject({ method: "POST", redirect: "error" });
});
