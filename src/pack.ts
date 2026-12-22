// Verifying an evidence pack bundle: one signed manifest.
//
// The signed bytes are UTF-8 of the format name, a line feed, and the
// manifest text exactly as the bundle carries it. Total: never throws.

import { UUID, sha256Hex } from "./canonical.js";
import { verifyEd25519Strict } from "./ed25519.js";
import type { CheckResult, CheckStatus } from "./export.js";
import { compareInstants, parseInstant, selectVerificationKey, type SigningKey } from "./keys.js";

export const PACK_FORMAT = "consentos-evidence-pack-1";
export const KEY_PATH = "/.well-known/consentos-ledger-keys/";
/** The longest the service allows between a pack's issued_at and the moment it is signed and recorded. */
export const PACK_ISSUE_ALLOWANCE_MS = 120_000;

export type PackVerdict = {
  verified: boolean;
  results: CheckResult[];
  /** The parsed manifest, present only when every check passed. */
  manifest?: Record<string, unknown>;
};

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

function parseManifest(value: unknown): Record<string, unknown> | null {
  if (typeof value !== "string") return null;
  try {
    const parsed: unknown = JSON.parse(value);
    return isObject(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

/** Checks a pack bundle against one key document (the JSON the key endpoint returns). */
export async function verifyEvidencePack(bundle: unknown, keyDocument: unknown): Promise<PackVerdict> {
  const results: CheckResult[] = [];
  const check = (name: string, ok: boolean, reason: string): boolean => {
    const status: CheckStatus = ok ? "pass" : "fail";
    results.push(ok ? { check: name, subject: "pack", status } : { check: name, subject: "pack", status, reason });
    return ok;
  };
  const done = (manifest?: Record<string, unknown>): PackVerdict => {
    const verified = results.every((r) => r.status === "pass");
    return verified && manifest !== undefined ? { verified, results, manifest } : { verified, results };
  };

  if (!check("bundle shape", isObject(bundle) && isObject(keyDocument), "malformed_input")) return done();
  const b = bundle as Record<string, unknown>;
  const key = keyDocument as Record<string, unknown>;

  check("bundle format", b.format === PACK_FORMAT, "unknown_format");
  const keyId = typeof b.key_id === "string" ? b.key_id : null;
  check("public key path", keyId !== null && b.public_key_path === KEY_PATH + keyId, "key_path_mismatch");
  check("key document matches key id", key.key_id === b.key_id, "key_id_mismatch");

  const manifest = parseManifest(b.manifest_canonical);
  if (!check("manifest parses", manifest !== null, "malformed_manifest") || manifest === null) return done();
  check("manifest names the key", manifest.key_id === b.key_id, "manifest_key_mismatch");
  const typed = typeof manifest.org_id === "string" && UUID.test(manifest.org_id) && typeof manifest.issued_at === "string";
  if (!check("manifest organisation and issue time", typed, "malformed_manifest")) return done();

  const bytes = new TextEncoder().encode(`${PACK_FORMAT}\n${b.manifest_canonical as string}`);
  check("manifest hash", (await sha256Hex(bytes)) === b.manifest_sha256, "manifest_hash_differs");

  // The key must belong to the organisation the manifest names and be current when the pack was issued.
  // The service stamps issued_at before it loads the signing key, so a key created or rotated in while
  // the pack was being built carries a created_at slightly later than issued_at. The service refuses to
  // record a pack more than 120 seconds after issued_at, which bounds that gap.
  const ref = { org_id: String(manifest.org_id), key_id: keyId };
  let selection = selectVerificationKey([key as unknown as SigningKey], { ...ref, signed_at: String(manifest.issued_at) });
  if (selection.status === "unverifiable" && selection.reason === "signed_before_key_created") {
    // Accept when the key came into use inside the allowance: created no later than issued_at plus
    // 120 seconds, and not retired at the instant it was created.
    const issued = parseInstant(manifest.issued_at);
    const created = parseInstant(key.created_at);
    if (issued && created) {
      const latest = { seconds: issued.seconds + PACK_ISSUE_ALLOWANCE_MS / 1000, micros: issued.micros };
      const atCreation = selectVerificationKey([key as unknown as SigningKey], { ...ref, signed_at: String(key.created_at) });
      if (compareInstants(created, latest) <= 0 && atCreation.status === "selected") selection = atCreation;
    }
  }
  const selected = selection.status === "selected";
  check("key valid for this pack", selected, selected ? "" : (selection as { reason: string }).reason);
  check("manifest signature", selected && (await verifyEd25519Strict(key.public_key, b.ed25519_sig, bytes)), "signature_invalid");

  return done(manifest);
}
