// Choosing the key a record must be verified with (SPEC.md section 9.4).
import { publicKeyProblem } from "./ed25519.js";

export type SigningKey = {
  key_id: string;
  org_id: string;
  algorithm: string;
  public_key: string;
  created_at: string;
  retired_at: string | null;
};

/** What a signed record contributes to key selection. */
export type SignedRecordRef = {
  org_id: string;
  /** The key id stored on the record when it was signed. */
  key_id: string | null | undefined;
  /** The signed timestamp of the record (granted_at, created_at, ...). */
  signed_at: string;
};

export type UnverifiableReason =
  | "missing_key_id"
  | "unknown_key_id"
  | "ambiguous_key_id"
  | "org_mismatch"
  | "unsupported_algorithm"
  | "malformed_public_key"
  | "small_order_public_key"
  | "off_curve_public_key"
  | "mixed_order_public_key"
  | "malformed_timestamp"
  | "signed_before_key_created"
  | "signed_after_key_retired";

export type VerificationKeySelection =
  | { status: "selected"; key: SigningKey }
  | { status: "unverifiable"; reason: UnverifiableReason; keyId: string | null };

function unverifiable(reason: UnverifiableReason, keyId: string | null): VerificationKeySelection {
  return { status: "unverifiable", reason, keyId };
}

/**
 * Chooses the key a record must be verified with: the registry row whose
 * key_id is the one stored on the record, never the org's current key and
 * never a fallback. A key is valid from its created_at (inclusive) until its
 * retired_at (exclusive), so a retired key keeps verifying records signed
 * before it was retired, and at a rotation the old and new keys hand over at
 * one instant with no overlap.
 *
 * Pure and total: bad data yields "unverifiable" with a reason, never a throw.
 */
export function selectVerificationKey(
  keys: readonly SigningKey[],
  record: SignedRecordRef
): VerificationKeySelection {
  const recordKeyId =
    typeof record?.key_id === "string" && record.key_id !== "" ? record.key_id : null;
  if (recordKeyId === null) return unverifiable("missing_key_id", null);

  const matches = (Array.isArray(keys) ? keys : []).filter(
    (k) => typeof k === "object" && k !== null && k.key_id === recordKeyId
  );
  if (matches.length === 0) return unverifiable("unknown_key_id", recordKeyId);
  if (matches.length > 1) return unverifiable("ambiguous_key_id", recordKeyId);

  const key = matches[0];
  if (
    typeof key.org_id !== "string" ||
    key.org_id === "" ||
    typeof record.org_id !== "string" ||
    key.org_id !== record.org_id
  ) {
    return unverifiable("org_mismatch", recordKeyId);
  }
  if (key.algorithm !== "ed25519") return unverifiable("unsupported_algorithm", recordKeyId);
  const keyProblem = publicKeyProblem(key.public_key);
  if (keyProblem === "malformed") return unverifiable("malformed_public_key", recordKeyId);
  if (keyProblem === "small_order") return unverifiable("small_order_public_key", recordKeyId);
  if (keyProblem === "off_curve") return unverifiable("off_curve_public_key", recordKeyId);
  if (keyProblem === "mixed_order") return unverifiable("mixed_order_public_key", recordKeyId);

  const signedAt = parseInstant(record.signed_at);
  const createdAt = parseInstant(key.created_at);
  // retired_at must be present: null for a current key. A document without it is incomplete, not current.
  const retiredAt = key.retired_at === null ? null : parseInstant(key.retired_at);
  if (!signedAt || !createdAt || (key.retired_at !== null && !retiredAt)) {
    return unverifiable("malformed_timestamp", recordKeyId);
  }

  if (compareInstants(signedAt, createdAt) < 0) {
    return unverifiable("signed_before_key_created", recordKeyId);
  }
  if (retiredAt && compareInstants(signedAt, retiredAt) >= 0) {
    return unverifiable("signed_after_key_retired", recordKeyId);
  }
  return { status: "selected", key };
}

// Key timestamps carry microseconds; Date keeps milliseconds. Comparing
// Dates would call two instants a few microseconds apart equal, so the
// fraction is kept separately. An explicit zone is required: a timestamp
// without one is ambiguous and is treated as malformed.
export type Instant = { seconds: number; micros: number };

const TIMESTAMP_PATTERN =
  /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}(?::?\d{2})?)$/i;

export function parseInstant(value: unknown): Instant | null {
  if (typeof value !== "string") return null;
  const m = TIMESTAMP_PATTERN.exec(value);
  if (!m) return null;
  const [, year, month, day, hour, minute, second, fraction = "", zone] = m;

  const y = Number(year);
  const mo = Number(month);
  const d = Number(day);
  if (mo < 1 || mo > 12 || d < 1 || new Date(Date.UTC(y, mo - 1, d)).getUTCDate() !== d) {
    return null;
  }
  if (Number(hour) > 23 || Number(minute) > 59 || Number(second) > 59) return null;

  const ms = Date.parse(`${year}-${month}-${day}T${hour}:${minute}:${second}${normaliseZone(zone)}`);
  if (Number.isNaN(ms)) return null;
  return { seconds: ms / 1000, micros: Number(fraction.padEnd(6, "0").slice(0, 6)) };
}

// "+05" and "+0530" become "+05:00" and "+05:30", the form Date.parse reads.
function normaliseZone(zone: string): string {
  if (zone.toUpperCase() === "Z") return "Z";
  const digits = zone.slice(1).replace(":", "");
  return `${zone[0]}${digits.slice(0, 2)}:${digits.slice(2, 4).padEnd(2, "0")}`;
}

export function compareInstants(a: Instant, b: Instant): number {
  return a.seconds - b.seconds || a.micros - b.micros;
}
