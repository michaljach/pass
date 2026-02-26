import { argon2id } from "@noble/hashes/argon2";
import { sha256 } from "@noble/hashes/sha256";
import { fromBase64Url, toBase64Url } from "./base64";

export type Envelope = {
  v: number;
  alg: "aes-256-gcm";
  kid?: string;
  nonce: string;
  aad: string;
  ct: string;
};

export async function randomBytes(size: number): Promise<Uint8Array> {
  const bytes = new Uint8Array(size);
  crypto.getRandomValues(bytes);
  return bytes;
}

export async function deriveMasterKey(params: {
  password: string;
  salt: Uint8Array;
  mCostKiB: number;
  tCost: number;
}): Promise<Uint8Array> {
  const encoder = new TextEncoder();
  const mCost = Math.max(params.mCostKiB, 65536);
  const tCost = Math.max(params.tCost, 2);
  const derived = argon2id(encoder.encode(params.password), params.salt, {
    m: mCost,
    t: tCost,
    p: 1,
    dkLen: 32
  });
  return new Uint8Array(derived);
}

export async function authVerifier(masterKey: Uint8Array): Promise<Uint8Array> {
  return sha256(masterKey);
}

export async function createSigningKeypair(): Promise<{ publicKey: Uint8Array; privateKey: Uint8Array }> {
  return {
    publicKey: await randomBytes(32),
    privateKey: await randomBytes(64)
  };
}

function utf8(input: string): Uint8Array {
  return new TextEncoder().encode(input);
}

function text(input: Uint8Array): string {
  return new TextDecoder().decode(input);
}

async function importAESKey(key: Uint8Array, usage: KeyUsage): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", toArrayBuffer(key), { name: "AES-GCM", length: 256 }, false, [usage]);
}

function normalizeBytes(bytes: Uint8Array): Uint8Array {
  const out = new Uint8Array(bytes.length);
  out.set(bytes);
  return out;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const out = new Uint8Array(new ArrayBuffer(bytes.length));
  out.set(bytes);
  return out.buffer;
}

export async function encryptJSON(key: Uint8Array, payload: unknown, aadPayload: Record<string, unknown>, kid?: string): Promise<Envelope> {
  const nonce = await randomBytes(12);
  const aad = utf8(JSON.stringify(aadPayload));
  const pt = utf8(JSON.stringify(payload));
  const cryptoKey = await importAESKey(key, "encrypt");
  const ctBuffer = await crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv: toArrayBuffer(nonce),
      additionalData: toArrayBuffer(aad),
      tagLength: 128
    },
    cryptoKey,
    toArrayBuffer(pt)
  );
  const ct = new Uint8Array(ctBuffer);
  return {
    v: 1,
    alg: "aes-256-gcm",
    kid,
    nonce: toBase64Url(nonce),
    aad: toBase64Url(aad),
    ct: toBase64Url(ct)
  };
}

export async function decryptJSON<T>(key: Uint8Array, envelope: Envelope): Promise<T> {
  const nonce = fromBase64Url(envelope.nonce);
  const aad = fromBase64Url(envelope.aad);
  const ct = fromBase64Url(envelope.ct);
  const cryptoKey = await importAESKey(key, "decrypt");
  const ptBuffer = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: toArrayBuffer(nonce),
      additionalData: toArrayBuffer(aad),
      tagLength: 128
    },
    cryptoKey,
    toArrayBuffer(ct)
  );
  const pt = new Uint8Array(ptBuffer);
  return JSON.parse(text(pt)) as T;
}

export async function wrapKey(wrappingKey: Uint8Array, targetKey: Uint8Array, scope: string): Promise<Envelope> {
  return encryptJSON(
    wrappingKey,
    { key: toBase64Url(targetKey) },
    { scope }
  );
}

export async function unwrapKey(wrappingKey: Uint8Array, wrapped: Envelope): Promise<Uint8Array> {
  const payload = await decryptJSON<{ key: string }>(wrappingKey, wrapped);
  return fromBase64Url(payload.key);
}
