import * as ed from "@noble/ed25519";
import { sha512 } from "@noble/hashes/sha512";
import { sha256 } from "@noble/hashes/sha256";
import { bytesToHex } from "@noble/hashes/utils";

ed.etc.sha512Sync = (...msgs: Uint8Array[]) => sha512(ed.etc.concatBytes(...msgs));

export function sha256Hex(data: Uint8Array): string {
  return bytesToHex(sha256(data));
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    const sub = bytes.subarray(i, i + chunk);
    binary += String.fromCharCode(...sub);
  }
  return btoa(binary);
}

export function base64ToBytes(b64: string): Uint8Array {
  const clean = b64.trim();
  const binary = atob(clean);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function base64UrlToString(b64url: string): string {
  let s = b64url.trim().replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4 !== 0) s += "=";
  const bytes = base64ToBytes(s);
  return new TextDecoder().decode(bytes);
}

export function signRequestHeaders(
  privateKeySeedB64: string,
  actorId: string,
  method: string,
  requestUri: string,
  body: Uint8Array,
  ifMatch = ""
): Record<string, string> {
  const seed = base64ToBytes(privateKeySeedB64);
  if (seed.length !== 32) {
    throw new Error(`Invalid Ed25519 private key seed length (${seed.length}, expected 32)`);
  }
  const ts = String(Math.floor(Date.now() / 1000));
  const contentSha = sha256Hex(body);
  const cleanIfMatch = ifMatch.trim().replace(/^"|"$/g, "");
  const canonical = [
    method.toUpperCase(),
    requestUri,
    ts,
    contentSha.toLowerCase(),
    cleanIfMatch,
  ].join("\n");

  const msgBytes = new TextEncoder().encode(canonical);
  const sig = ed.sign(msgBytes, seed);

  const headers: Record<string, string> = {
    "X-MDRelay-Actor": actorId,
    "X-MDRelay-Timestamp": ts,
    "X-MDRelay-Content-SHA256": contentSha,
    "X-MDRelay-Signature": bytesToBase64(sig),
  };
  if (cleanIfMatch) {
    headers["If-Match"] = cleanIfMatch;
  }
  return headers;
}
