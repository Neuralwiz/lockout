import { canonicalize } from "./canonical.js";
import type { EvidenceCheckpointBody, JsonValue } from "./types.js";

const encoder = new TextEncoder();
// The trailing NUL separates this protocol domain from every other hash/signature use.
const HASH_DOMAIN = encoder.encode("LOCKOUT:EVIDENCE:V1\0");
const SIGN_DOMAIN = encoder.encode("LOCKOUT:SIGNATURE:V1\0");
const CHECKPOINT_SIGN_DOMAIN = encoder.encode("LOCKOUT:CHECKPOINT:V1\0");

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const output = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    output.set(part, offset);
    offset += part.length;
  }
  return output;
}

export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

export function fromHex(hex: string): Uint8Array {
  if (!/^(?:[0-9a-f]{2})+$/i.test(hex)) throw new TypeError("Invalid hexadecimal value");
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i += 1) bytes[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return bytes;
}

export async function sha256(bytes: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", bytes as BufferSource);
  return toHex(new Uint8Array(digest));
}

export async function hashEvidence(canonicalBody: string): Promise<string> {
  return sha256(concatBytes(HASH_DOMAIN, encoder.encode(canonicalBody)));
}

/** Generate an extractable ephemeral pair for tests and local fixtures only. */
export async function generateEphemeralEd25519KeyPair(): Promise<CryptoKeyPair> {
  return crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]) as Promise<CryptoKeyPair>;
}

export async function exportRawPublicKey(publicKey: CryptoKey): Promise<string> {
  const raw = await crypto.subtle.exportKey("raw", publicKey);
  return toHex(new Uint8Array(raw));
}

export async function importRawPublicKey(hex: string): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", fromHex(hex) as BufferSource, { name: "Ed25519" }, true, ["verify"]);
}

export async function signEvidenceHash(hash: string, privateKey: CryptoKey): Promise<string> {
  const signature = await crypto.subtle.sign(
    { name: "Ed25519" },
    privateKey,
    concatBytes(SIGN_DOMAIN, encoder.encode(hash)) as BufferSource
  );
  return toHex(new Uint8Array(signature));
}

export async function verifyEvidenceSignature(hash: string, signatureHex: string, publicKey: CryptoKey): Promise<boolean> {
  try {
    return await crypto.subtle.verify(
      { name: "Ed25519" },
      publicKey,
      fromHex(signatureHex) as BufferSource,
      concatBytes(SIGN_DOMAIN, encoder.encode(hash)) as BufferSource
    );
  } catch {
    return false;
  }
}

/** Sign a canonical, domain-separated checkpoint using the independent anchor's private key. */
export async function signEvidenceCheckpoint(
  checkpoint: EvidenceCheckpointBody,
  privateKey: CryptoKey
): Promise<string> {
  const canonical = canonicalize(checkpoint as unknown as JsonValue);
  const signature = await crypto.subtle.sign(
    { name: "Ed25519" }, privateKey,
    concatBytes(CHECKPOINT_SIGN_DOMAIN, encoder.encode(canonical)) as BufferSource
  );
  return toHex(new Uint8Array(signature));
}

/** Verify an independently published checkpoint; this key must come from a separately trusted source. */
export async function verifyEvidenceCheckpointSignature(
  checkpoint: EvidenceCheckpointBody,
  signatureHex: string,
  publicKey: CryptoKey
): Promise<boolean> {
  try {
    if (!/^(?:[0-9a-f]{2}){64}$/i.test(signatureHex)) return false;
    const canonical = canonicalize(checkpoint as unknown as JsonValue);
    return await crypto.subtle.verify(
      { name: "Ed25519" }, publicKey, fromHex(signatureHex) as BufferSource,
      concatBytes(CHECKPOINT_SIGN_DOMAIN, encoder.encode(canonical)) as BufferSource
    );
  } catch {
    return false;
  }
}
