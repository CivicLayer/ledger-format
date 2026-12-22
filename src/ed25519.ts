// Strict Ed25519 verification (SPEC.md section 9.2) and public key checks.
import { ed25519 } from "@noble/curves/ed25519.js";

const KEY_ID_PATTERN = /^k1_[0-9a-f]{32}$/;
// 32 bytes, unpadded base64url: 43 characters, and the last one carries two
// bits that must be zero, so only 16 characters can end a canonical encoding.
const PUBLIC_KEY_PATTERN = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/;

export function isValidKeyId(value: unknown): value is string {
  return typeof value === "string" && KEY_ID_PATTERN.test(value);
}

// The canonical small-order encodings with the x-sign bit cleared (orders 4,
// 1, 8, 8 and 2). A small-order
// public key lets anyone forge a signature, so it must never be registered
// or used.
const SMALL_ORDER_Y_HEX = new Set([
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0100000000000000000000000000000000000000000000000000000000000000",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
]);
// Bytes 1-31 of p = 2^255 - 19, little-endian. Byte 0 of p is 0xed.
const P_HIGH_BYTES_HEX = "ff".repeat(30) + "7f";

export type PublicKeyProblem = "malformed" | "small_order" | "off_curve" | "mixed_order";

// Answers per key string, so a verifier checking many records under one key
// does the point arithmetic once. Bounded; cleared when full.
const PROBLEM_CACHE_LIMIT = 1024;
const problemCache = new Map<string, PublicKeyProblem | null>();

/**
 * Why a public key is unacceptable, or null when it is fine:
 *   malformed    not canonical unpadded base64url of 32 bytes, or y >= p
 *   small_order  a small-order point: anyone can forge under it
 *   off_curve    no point on the curve has this encoding
 *   mixed_order  on the curve but not in the prime-order subgroup (A + T for
 *                a torsion point T): eight encodings would then name one
 *                private key, and verifiers disagree on its signatures
 *
 * Off-curve and mixed-order keys are NOT refused by WebCrypto: common
 * runtimes import an off-curve key and just fail every verify, and they accept
 * some signatures under a mixed-order key. So this check, not the runtime,
 * decides whether a key may verify anything.
 */
export function publicKeyProblem(value: unknown): PublicKeyProblem | null {
  if (typeof value !== "string" || !PUBLIC_KEY_PATTERN.test(value)) return "malformed";

  const cached = problemCache.get(value);
  if (cached !== undefined) return cached;

  const problem = decodedKeyProblem(value);
  if (problemCache.size >= PROBLEM_CACHE_LIMIT) problemCache.clear();
  problemCache.set(value, problem);
  return problem;
}

function decodedKeyProblem(value: string): PublicKeyProblem | null {
  const bytes = Uint8Array.from(
    atob(value.replace(/-/g, "+").replace(/_/g, "/") + "="),
    (c) => c.charCodeAt(0)
  );
  const y = Array.from(bytes, (b, i) => (i === 31 ? b & 0x7f : b));
  const hex = y.map((b) => b.toString(16).padStart(2, "0")).join("");

  if (hex.slice(2) === P_HIGH_BYTES_HEX && y[0] >= 0xed) return "malformed";
  if (SMALL_ORDER_Y_HEX.has(hex)) return "small_order";

  let point;
  try {
    // zip215 = false: strict RFC 8032 decoding.
    point = ed25519.Point.fromBytes(bytes, false);
  } catch {
    return "off_curve";
  }
  if (point.isSmallOrder()) return "small_order";
  if (!point.isTorsionFree()) return "mixed_order";
  return null;
}

export function isValidPublicKey(value: unknown): value is string {
  return publicKeyProblem(value) === null;
}

export type SignatureProblem =
  | "length"
  | "s_not_canonical"
  | "r_noncanonical"
  | "r_small_order"
  | "r_mixed_order";

/** The order of the Ed25519 prime-order subgroup. */
const L = BigInt(2) ** BigInt(252) + BigInt("27742317777372353535851937790883648493");
const SIGNATURE_BYTES = 64;
const B64URL = /^[A-Za-z0-9_-]*$/;

/** Unpadded base64url. */
export function encodeBase64Url(bytes: Uint8Array): string {
  return btoa(Array.from(bytes, (b) => String.fromCharCode(b)).join(""))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

/**
 * Strict unpadded base64url decode: null (never a throw) for padding, the
 * standard alphabet, whitespace, an impossible length, or non-zero unused
 * trailing bits. So each byte string has exactly one accepted spelling.
 */
export function decodeBase64Url(text: unknown): Uint8Array<ArrayBuffer> | null {
  if (typeof text !== "string" || !B64URL.test(text) || text.length % 4 === 1) return null;
  let binary: string;
  try {
    binary = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
  } catch {
    return null;
  }
  const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0));
  return encodeBase64Url(bytes) === text ? bytes : null;
}

function littleEndianToBigInt(bytes: Uint8Array): bigint {
  return bytes.reduceRight((acc, b) => (acc << BigInt(8)) | BigInt(b), BigInt(0));
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}

function rProblem(r: Uint8Array): SignatureProblem | null {
  let point;
  try {
    // zip215 = false: strict RFC 8032 decoding, refuses y >= p and x = 0
    // with the sign bit set.
    point = ed25519.Point.fromBytes(r, false);
  } catch {
    return "r_noncanonical";
  }
  // Belt and braces: the only accepted encoding is the one the point
  // re-encodes to.
  if (!sameBytes(point.toBytes(), r)) return "r_noncanonical";
  if (point.isSmallOrder()) return "r_small_order";
  if (!point.isTorsionFree()) return "r_mixed_order";
  return null;
}

/**
 * Why a signature (R || S) is unacceptable whatever the key, or null. The
 * instanceof guard stays despite the type: verifier scripts are plain JS and
 * pass whatever they decoded.
 */
export function signatureProblem(sig: Uint8Array): SignatureProblem | null {
  if (!(sig instanceof Uint8Array) || sig.length !== SIGNATURE_BYTES) return "length";
  if (littleEndianToBigInt(sig.subarray(32)) >= L) return "s_not_canonical";
  return rProblem(sig.subarray(0, 32));
}

/**
 * Verifies an Ed25519 signature under the strict profile above. The key and
 * signature are unpadded base64url strings, typed unknown because they come
 * from untrusted rows. Resolves false on any bad input.
 */
export async function verifyEd25519Strict(
  publicKeyB64url: unknown,
  sigB64url: unknown,
  message: Uint8Array
): Promise<boolean> {
  try {
    if (!(message instanceof Uint8Array)) return false;
    const sig = decodeBase64Url(sigB64url);
    if (sig === null || signatureProblem(sig) !== null) return false;
    if (publicKeyProblem(publicKeyB64url) !== null) return false;
    const publicKey = decodeBase64Url(publicKeyB64url);
    if (publicKey === null) return false;
    const key = await crypto.subtle.importKey("raw", publicKey, { name: "Ed25519" }, false, ["verify"]);
    return await crypto.subtle.verify("Ed25519", key, sig, new Uint8Array(message));
  } catch {
    return false;
  }
}
