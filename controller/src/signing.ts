const encoder = new TextEncoder();
const base64URLPattern = /^[A-Za-z0-9_-]+$/;

export function bytesToBase64URL(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

export function base64URLToBytes(value: string): Uint8Array {
  const padded = value.replaceAll("-", "+").replaceAll("_", "/").padEnd(Math.ceil(value.length / 4) * 4, "=");
  const binary = atob(padded);
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

export function rawSigningKey(value: string): Uint8Array {
  const normalized = value.trim();
  if (!normalized || normalized.includes("=") || !base64URLPattern.test(normalized)) throw new Error("invalid_public_key");
  const bytes = base64URLToBytes(normalized);
  if (bytes.length !== 32 && !(bytes.length === 97 && bytes[0] === 4)) throw new Error("invalid_public_key");
  return bytes;
}

export async function validateSigningPublicKey(value: string): Promise<boolean> {
  try {
    const bytes = rawSigningKey(value);
    await crypto.subtle.importKey("raw", bytesToArrayBuffer(bytes), bytes.length === 97 ? p384 : ed25519, false, ["verify"]);
    return true;
  } catch {
    return false;
  }
}

export async function signCompact(payload: Record<string, unknown>, jwk: JsonWebKey): Promise<string> {
  const body = encoder.encode(JSON.stringify(payload));
  const signature = await signBytes(body, jwk);
  return `${bytesToBase64URL(body)}.${bytesToBase64URL(signature)}`;
}

const p384 = { name: "ECDSA", namedCurve: "P-384" };
const es384 = { name: "ECDSA", hash: "SHA-384" };
const ed25519 = { name: "Ed25519" };

export function signingAlgorithm(jwk: JsonWebKey): "ES384" | "Ed25519" {
  if (jwk.kty === "EC" && jwk.crv === "P-384") return "ES384";
  if (jwk.kty === "OKP" && jwk.crv === "Ed25519") return "Ed25519";
  throw new Error("unsupported_signing_key");
}

export async function signBytes(body: Uint8Array, jwk: JsonWebKey): Promise<Uint8Array> {
  const ec = signingAlgorithm(jwk) === "ES384";
  const key = await crypto.subtle.importKey("jwk", jwk, ec ? p384 : ed25519, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign(ec ? es384 : ed25519, key, bytesToArrayBuffer(body)));
}

export async function verifyBytes(body: Uint8Array, signature: Uint8Array, jwk: JsonWebKey): Promise<boolean> {
  const ec = signingAlgorithm(jwk) === "ES384";
  if (signature.length !== (ec ? 96 : 64)) return false;
  const raw = rawSigningKey(publicKeyFromJWK(jwk));
  const key = await crypto.subtle.importKey("raw", bytesToArrayBuffer(raw), ec ? p384 : ed25519, false, ["verify"]);
  return crypto.subtle.verify(ec ? es384 : ed25519, key, bytesToArrayBuffer(signature), bytesToArrayBuffer(body));
}

export function publicKeyFromJWK(jwk: JsonWebKey): string {
  if (!jwk.x) throw new Error("missing_public_key");
  if (signingAlgorithm(jwk) === "Ed25519") return jwk.x;
  const x = base64URLToBytes(jwk.x);
  const y = base64URLToBytes(jwk.y ?? "");
  if (x.length !== 48 || y.length !== 48) throw new Error("invalid_public_key");
  return bytesToBase64URL(new Uint8Array([4, ...x, ...y]));
}

export async function kidFromPublicKey(publicKey: string): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytesToArrayBuffer(rawSigningKey(publicKey))));
  return bytesToBase64URL(digest.slice(0, 8));
}

export async function kidFromJWK(jwk: JsonWebKey): Promise<string> {
  return kidFromPublicKey(publicKeyFromJWK(jwk));
}

export async function sha256Hex(value: string): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(value)));
  return Array.from(digest, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function bytesToArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const buffer = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(buffer).set(bytes);
  return buffer;
}
