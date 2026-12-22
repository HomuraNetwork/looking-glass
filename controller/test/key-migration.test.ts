import { expect, it } from "vitest";
import { encryptForNode, validateEncryptionPublicKey } from "../src/certificate-encryption";
import { generateRuntimeSecretValue } from "../src/runtime-secrets";
import { base64URLToBytes, bytesToBase64URL, publicKeyFromJWK, signBytes, validateSigningPublicKey, verifyBytes } from "../src/signing";

it("uses ES384 for new keys and verifies only the configured key", async () => {
  const key = JSON.parse(await generateRuntimeSecretValue("LG_TOKEN_SIGN_JWK"));
  expect(key.crv).toBe("P-384");
  expect(await validateSigningPublicKey(publicKeyFromJWK(key))).toBe(true);
  const message = new TextEncoder().encode("payload");
  const signature = await signBytes(message, key);
  expect(signature.length).toBe(96);
  expect(await verifyBytes(message, signature, key)).toBe(true);
  expect(await verifyBytes(message, signature.subarray(0, 64), key)).toBe(false);
  expect(await verifyBytes(message, signature, JSON.parse(await generateRuntimeSecretValue("LG_ADMIN_SIGN_JWK")))).toBe(false);
  expect(await validateSigningPublicKey(bytesToBase64URL(new Uint8Array(97)))).toBe(false);
});

it.each(["P-384", "P-256"])("encrypts a certificate for a %s recipient", async (namedCurve) => {
  const params = { name: "ECDH", namedCurve };
  const keys = await crypto.subtle.generateKey(params, true, ["deriveBits"]);
  const publicKey = bytesToBase64URL(new Uint8Array(await crypto.subtle.exportKey("raw", keys.publicKey)));
  expect(await validateEncryptionPublicKey(publicKey)).toBe(true);
  const envelope = await encryptForNode("test-cert", publicKey);
  expect(envelope.alg).toBe(namedCurve === "P-384" ? "ECDH-P384+A256GCM" : "ECDH-P256+A256GCM");
  const raw = (s: string) => new Uint8Array(base64URLToBytes(s)).buffer;
  const epk = await crypto.subtle.importKey("raw", raw(envelope.epk), params, false, []);
  const secret = await crypto.subtle.deriveBits({ name: "ECDH", public: epk }, keys.privateKey, namedCurve === "P-384" ? 384 : 256);
  const key = await crypto.subtle.importKey("raw", await crypto.subtle.digest("SHA-256", secret), "AES-GCM", false, ["decrypt"]);
  const plaintext = await crypto.subtle.decrypt({ name: "AES-GCM", iv: raw(envelope.iv) }, key, raw(envelope.ciphertext));
  expect(new TextDecoder().decode(plaintext)).toBe("test-cert");
});
