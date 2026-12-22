// The byte format a 1.1 ledger record is signed over (SPEC.md sections 2 to 5 and 8).
//
// Canonical bytes = UTF-8 of LEDGER_PREFIX + JSON.stringify(fields), where
// fields is an array of strings. JSON gives unambiguous field boundaries, which
// the 1.0 "|" join does not. The first field names the record kind, so an
// artifact, an event and a chain row can never share bytes.
//
// This module has no dependencies. It uses only TextEncoder and WebCrypto, so
// it runs unchanged in Node, browsers and edge runtimes.

export const LEDGER_PREFIX = "consentos-ledger-1.1\n";
export const LEDGER_SCHEMA_VERSION = "1.1";
/** The longest a record may sit between its signature and its insert. */
export const LEDGER_MAX_SIGN_TO_INSERT_MS = 15000;

export class LedgerFormatError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "LedgerFormatError";
  }
}

export type ArtifactCanonicalFields = {
  readonly artifact_id: string;
  readonly org_id: string;
  readonly principal_email: string;
  readonly purpose_code: string;
  readonly mechanism: string;
  readonly granted_at: string;
  readonly expires_at: string | null;
  readonly notice_version_id: string | null;
  /** Lowercase hex SHA-256 of the notice, or null when unbound. */
  readonly notice_sha256: string | null;
  readonly key_id: string;
};

export type EventCanonicalFields = {
  readonly event_id: string;
  readonly artifact_id: string;
  readonly org_id: string;
  readonly event_type: string;
  readonly actor: string;
  readonly mechanism: string;
  readonly created_at: string;
  readonly key_id: string;
};

/**
 * A signed withdrawal (SPEC.md section 5.3): a keyed consent_events row
 * with event_type "withdrawn". created_at is the database signed_at.
 */
export type WithdrawalCanonicalFields = {
  readonly event_id: string;
  readonly artifact_id: string;
  readonly org_id: string;
  /** One of SIGNED_WITHDRAWAL_ACTORS. */
  readonly actor: string;
  /** Exactly SIGNED_WITHDRAWAL_MECHANISM. */
  readonly mechanism: string;
  /** When the withdrawal was asked for; never after created_at. */
  readonly requested_at: string;
  readonly created_at: string;
  readonly key_id: string;
};

/**
 * A signed import (SPEC.md section 5.4): a 1.1 consent_artifacts row with
 * mechanism "import" and no keyed grant event. The asserted times are the
 * fiduciary's claim; signed_at (the row's created_at) is when ConsentOS
 * received it.
 */
export type ImportCanonicalFields = {
  readonly artifact_id: string;
  readonly org_id: string;
  readonly principal_email: string;
  readonly purpose_code: string;
  readonly asserted_granted_at: string;
  readonly asserted_withdrawn_at: string | null;
  readonly expires_at: string | null;
  readonly key_id: string;
  readonly signed_at: string;
};

/**
 * The record kinds a chain row can name. The first canonical field is the
 * kind, so no two kinds share bytes. ("chain" is the chain row's own tag, not
 * a record kind.)
 */
export type LedgerKind =
  | "artifact"
  | "event"
  | "withdrawal"
  | "import"
  // Reserved for the parental consent evidence format (SPEC.md section 8.3).
  | "parental_attempt"
  | "parental_decision"
  | "parental_link"
  | "parental_policy";

/**
 * The only actors a signed withdrawal may carry: the fiduciary
 * (dashboard) or a principal whose identity check passed. A public request
 * whose identity check failed is never signed.
 */
export const SIGNED_WITHDRAWAL_ACTORS: readonly string[] = ["data_fiduciary", "data_principal"];

/** The only mechanism a signed withdrawal carries. Widening it is a format change. */
export const SIGNED_WITHDRAWAL_MECHANISM = "withdrawal_form";

export type LedgerRecordTable =
  | "consent_artifacts"
  | "consent_events"
  // Reserved names (SPEC.md section 8.3): rows a verifier reports as not checked.
  | "parental_diligence_attempts"
  | "parental_diligence_decisions"
  | "parental_child_grant_links"
  | "child_purpose_policies";

export type ChainCanonicalFields = {
  readonly org_id: string;
  /**
   * Position in the org's chain, from 1. An export may carry it as a string:
   * callers convert it to a number first. A value above
   * Number.MAX_SAFE_INTEGER is refused (LedgerFormatError), never rounded.
   */
  readonly seq: number;
  readonly record_table: LedgerRecordTable;
  readonly record_id: string;
  readonly record_sha256: string;
  /** null for the first row of an org's chain. */
  readonly prev_chain_sha256: string | null;
  readonly key_id: string;
};

export const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
export const SHA256_HEX = /^[0-9a-f]{64}$/;
export const KEY_ID = /^k1_[0-9a-f]{32}$/;
const RECORD_TABLES: readonly string[] = [
  "consent_artifacts", "consent_events", "parental_diligence_attempts", "parental_diligence_decisions",
  "parental_child_grant_links", "child_purpose_policies",
];

function requireString(name: string, value: unknown): string {
  if (typeof value !== "string") throw new LedgerFormatError(`${name} must be a string`);
  if (value.includes("\u0000")) throw new LedgerFormatError(`${name} contains U+0000`);
  // A lone surrogate has no UTF-8 encoding.
  if (!value.isWellFormed()) throw new LedgerFormatError(`${name} is not well-formed UTF-16`);
  return value;
}

export function requireNonEmpty(name: string, value: unknown): string {
  const s = requireString(name, value);
  if (s === "") throw new LedgerFormatError(`${name} must not be empty`);
  return s;
}

// Messages name the field, never its value: a caller may log the error, and
// the value can be personal data.
export function requireShape(name: string, value: unknown, shape: RegExp): string {
  const s = requireString(name, value);
  if (!shape.test(s)) throw new LedgerFormatError(`${name} is malformed`);
  return s;
}

// RFC 3339 with an explicit offset, at most microsecond precision. No offset-less form: that would be read in the
// host's time zone.
const TIMESTAMP =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,6}))?(?:Z|([+-])(\d{2}):(\d{2}))$/;
const MIN_MS = new Date("0001-01-01T00:00:00.000Z").getTime();
const MAX_MS = new Date("9999-12-31T23:59:59.999Z").getTime();

function timestampError(): LedgerFormatError {
  return new LedgerFormatError("timestamp is not an RFC 3339 instant with an offset");
}

/** Milliseconds since the epoch for the wall-clock fields, or null if invalid. */
function wallClockMs(parts: readonly number[], fraction: string): number | null {
  const [year, month, day, hour, minute, second] = parts;
  if (year < 1 || hour > 23 || minute > 59 || second > 59) return null;
  const date = new Date(0);
  date.setUTCFullYear(year, month - 1, day); // full year: no 19xx mapping for 0..99
  if (date.getUTCFullYear() !== year || date.getUTCMonth() !== month - 1 || date.getUTCDate() !== day) {
    return null;
  }
  date.setUTCHours(hour, minute, second, Number(fraction.padEnd(3, "0").slice(0, 3)));
  return date.getTime();
}

/**
 * The millisecond "Z" form, extra digits truncated (SPEC.md section 4.1). It accepts
 * only `YYYY-MM-DDTHH:MM:SS[.f{1,6}](Z|+HH:MM|-HH:MM)` with a real calendar
 * date, years 0001..9999 before and after applying the offset. Anything else
 * throws LedgerFormatError.
 */
export function normalizeLedgerTimestamp(iso: string): string {
  const m = TIMESTAMP.exec(requireString("timestamp", iso));
  if (m === null) throw timestampError();
  const local = wallClockMs(m.slice(1, 7).map(Number), m[7] ?? "");
  const offsetHours = Number(m[9] ?? 0);
  const offsetMinutes = Number(m[10] ?? 0);
  if (local === null || offsetHours > 23 || offsetMinutes > 59) throw timestampError();
  const sign = m[8] === "-" ? -1 : 1;
  const utc = local - sign * (offsetHours * 60 + offsetMinutes) * 60_000;
  if (utc < MIN_MS || utc > MAX_MS) throw timestampError();
  return new Date(utc).toISOString();
}

/** UTF-8 of a prefix, then the fields as a JSON array of strings (the 1.1 and 1.2 record formats). */
export function encodeFields(prefix: string, fields: readonly string[]): Uint8Array<ArrayBuffer> {
  return new TextEncoder().encode(prefix + JSON.stringify(fields));
}

function encode(fields: readonly string[]): Uint8Array<ArrayBuffer> {
  return encodeFields(LEDGER_PREFIX, fields);
}

function noticeBinding(f: ArtifactCanonicalFields): [string, string] {
  if (f.notice_version_id === null && f.notice_sha256 === null) return ["", "unbound"];
  if (f.notice_version_id === null || f.notice_sha256 === null) {
    throw new LedgerFormatError("notice_version_id and notice_sha256 must both be set or both be null");
  }
  return [
    requireShape("notice_version_id", f.notice_version_id, UUID),
    requireShape("notice_sha256", f.notice_sha256, SHA256_HEX),
  ];
}

export function artifactCanonical(f: ArtifactCanonicalFields): Uint8Array<ArrayBuffer> {
  const [noticeVersionId, noticeSha] = noticeBinding(f);
  return encode([
    "artifact",
    requireShape("artifact_id", f.artifact_id, UUID),
    requireShape("org_id", f.org_id, UUID),
    requireNonEmpty("principal_email", f.principal_email),
    requireNonEmpty("purpose_code", f.purpose_code),
    requireNonEmpty("mechanism", f.mechanism),
    normalizeLedgerTimestamp(f.granted_at),
    f.expires_at === null ? "" : normalizeLedgerTimestamp(f.expires_at),
    LEDGER_SCHEMA_VERSION,
    noticeVersionId,
    noticeSha,
    requireShape("key_id", f.key_id, KEY_ID),
  ]);
}

export function eventCanonical(f: EventCanonicalFields): Uint8Array<ArrayBuffer> {
  return encode([
    "event",
    requireShape("event_id", f.event_id, UUID),
    requireShape("artifact_id", f.artifact_id, UUID),
    requireShape("org_id", f.org_id, UUID),
    requireNonEmpty("event_type", f.event_type),
    requireNonEmpty("actor", f.actor),
    requireNonEmpty("mechanism", f.mechanism),
    normalizeLedgerTimestamp(f.created_at),
    requireShape("key_id", f.key_id, KEY_ID),
  ]);
}

/** normalizeLedgerTimestamp, with an error that names the field (never the value). */
export function requireTimestamp(name: string, value: unknown): string {
  try {
    return normalizeLedgerTimestamp(value as string);
  } catch {
    throw new LedgerFormatError(`${name} is not an RFC 3339 instant with an offset`);
  }
}

/** Milliseconds of a normalised (millisecond "Z") timestamp. */
function ms(normalised: string): number {
  return Date.parse(normalised);
}

/**
 * requested_at <= created_at, compared at the signed (millisecond) precision,
 * as in importCanonical. The actor and mechanism are restricted here, not
 * only at the point of capture, so no signer can produce, and no verifier can accept, a
 * signed withdrawal by an unverified principal or through another mechanism.
 */
export function withdrawalCanonical(f: WithdrawalCanonicalFields): Uint8Array<ArrayBuffer> {
  const actor = requireNonEmpty("actor", f.actor);
  if (!SIGNED_WITHDRAWAL_ACTORS.includes(actor)) {
    throw new LedgerFormatError("actor is not a signed withdrawal actor");
  }
  const mechanism = requireNonEmpty("mechanism", f.mechanism);
  if (mechanism !== SIGNED_WITHDRAWAL_MECHANISM) {
    throw new LedgerFormatError("mechanism is not the signed withdrawal mechanism");
  }
  const requestedAt = requireTimestamp("requested_at", f.requested_at);
  const createdAt = requireTimestamp("created_at", f.created_at);
  if (ms(requestedAt) > ms(createdAt)) throw new LedgerFormatError("requested_at is after created_at");
  return encode([
    "withdrawal",
    requireShape("event_id", f.event_id, UUID),
    requireShape("artifact_id", f.artifact_id, UUID),
    requireShape("org_id", f.org_id, UUID),
    actor,
    mechanism,
    requestedAt,
    createdAt,
    requireShape("key_id", f.key_id, KEY_ID),
  ]);
}

/**
 * The import rules (SPEC.md section 5.4): asserted_granted_at < signed_at;
 * asserted_withdrawn_at, if set, in [asserted_granted_at, signed_at);
 * expires_at, if set, > asserted_granted_at.
 */
export function importCanonical(f: ImportCanonicalFields): Uint8Array<ArrayBuffer> {
  const grantedAt = requireTimestamp("asserted_granted_at", f.asserted_granted_at);
  const withdrawnAt =
    f.asserted_withdrawn_at === null ? null : requireTimestamp("asserted_withdrawn_at", f.asserted_withdrawn_at);
  const expiresAt = f.expires_at === null ? null : requireTimestamp("expires_at", f.expires_at);
  const signedAt = requireTimestamp("signed_at", f.signed_at);
  if (ms(grantedAt) >= ms(signedAt)) throw new LedgerFormatError("asserted_granted_at is not before signed_at");
  if (withdrawnAt !== null && ms(withdrawnAt) < ms(grantedAt)) {
    throw new LedgerFormatError("asserted_withdrawn_at is before asserted_granted_at");
  }
  if (withdrawnAt !== null && ms(withdrawnAt) >= ms(signedAt)) {
    throw new LedgerFormatError("asserted_withdrawn_at is not before signed_at");
  }
  if (expiresAt !== null && ms(expiresAt) <= ms(grantedAt)) {
    throw new LedgerFormatError("expires_at is not after asserted_granted_at");
  }
  return encode([
    "import",
    requireShape("artifact_id", f.artifact_id, UUID),
    requireShape("org_id", f.org_id, UUID),
    requireNonEmpty("principal_email", f.principal_email),
    requireNonEmpty("purpose_code", f.purpose_code),
    grantedAt,
    withdrawnAt ?? "",
    expiresAt ?? "",
    LEDGER_SCHEMA_VERSION,
    requireShape("key_id", f.key_id, KEY_ID),
    signedAt,
  ]);
}

function requireSeq(seq: unknown): string {
  if (typeof seq !== "number" || !Number.isSafeInteger(seq) || seq < 1) {
    throw new LedgerFormatError("seq must be a positive safe integer");
  }
  return String(seq);
}

/**
 * Chain bytes are also rebuilt by the operator's database, so every field is strictly
 * shaped ASCII: lowercase canonical uuids, lowercase hex hashes, a k1_ key id.
 */
export function chainCanonical(f: ChainCanonicalFields): Uint8Array<ArrayBuffer> {
  if (!RECORD_TABLES.includes(f.record_table)) {
    throw new LedgerFormatError("record_table is not a ledger table");
  }
  return encode([
    "chain",
    requireShape("org_id", f.org_id, UUID),
    requireSeq(f.seq),
    f.record_table,
    requireShape("record_id", f.record_id, UUID),
    requireShape("record_sha256", f.record_sha256, SHA256_HEX),
    f.prev_chain_sha256 === null
      ? "genesis"
      : requireShape("prev_chain_sha256", f.prev_chain_sha256, SHA256_HEX),
    requireShape("key_id", f.key_id, KEY_ID),
  ]);
}

/**
 * A daily anchor of one org's chain head (SPEC.md section 8.4). Signed by
 * the platform key, not an org key; never a chain row. Every field is strictly
 * shaped ASCII.
 */
export type AnchorCanonicalFields = {
  readonly org_id: string;
  /** YYYY-MM-DD, the UTC date of the run. */
  readonly anchor_date: string;
  /** 0 for an empty chain; then head_chain_sha256 and head_key_id are null. */
  readonly head_seq: number;
  readonly head_chain_sha256: string | null;
  readonly head_key_id: string | null;
  readonly org_entries_since_prev: number;
  /** null (with prev_anchor_sha256 null) for the org's first anchor. */
  readonly prev_anchor_date: string | null;
  readonly prev_anchor_sha256: string | null;
  /** Its UTC date must be anchor_date (the run is 00:15 UTC). */
  readonly generated_at: string;
  readonly anchor_key_id: string;
};

const ANCHOR_KEY_ID = /^a1_[0-9a-f]{32}$/;
const CALENDAR_DATE = /^(\d{4})-(\d{2})-(\d{2})$/;

/** A real YYYY-MM-DD calendar date, years 0001..9999. */
function requireDate(name: string, value: unknown): string {
  const m = CALENDAR_DATE.exec(requireString(name, value));
  if (m === null || wallClockMs([Number(m[1]), Number(m[2]), Number(m[3]), 0, 0, 0], "") === null) {
    throw new LedgerFormatError(`${name} is not a calendar date`);
  }
  return m[0];
}

function requireCount(name: string, value: unknown): string {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
    throw new LedgerFormatError(`${name} must be a non-negative safe integer`);
  }
  return String(value);
}

/** [head_seq, head_chain_sha256, head_key_id]: both head fields "" exactly when the chain is empty. */
function anchorHead(f: AnchorCanonicalFields): [string, string, string] {
  const seq = requireCount("head_seq", f.head_seq);
  if (f.head_seq === 0) {
    if (f.head_chain_sha256 !== null || f.head_key_id !== null) {
      throw new LedgerFormatError("head_chain_sha256 and head_key_id must be null when head_seq is 0");
    }
    return [seq, "", ""];
  }
  if (f.head_chain_sha256 === null) throw new LedgerFormatError("head_chain_sha256 must be set when head_seq > 0");
  if (f.head_key_id === null) throw new LedgerFormatError("head_key_id must be set when head_seq > 0");
  return [seq, requireShape("head_chain_sha256", f.head_chain_sha256, SHA256_HEX), requireShape("head_key_id", f.head_key_id, KEY_ID)];
}

/** [prev_anchor_date, prev_anchor_sha256]: ["", "genesis"] for the first anchor. */
function anchorPrev(f: AnchorCanonicalFields, anchorDate: string): [string, string] {
  if (f.prev_anchor_date === null && f.prev_anchor_sha256 === null) return ["", "genesis"];
  if (f.prev_anchor_date === null || f.prev_anchor_sha256 === null) {
    throw new LedgerFormatError("prev_anchor_date and prev_anchor_sha256 must both be set or both be null");
  }
  const prevDate = requireDate("prev_anchor_date", f.prev_anchor_date);
  if (prevDate >= anchorDate) throw new LedgerFormatError("prev_anchor_date is not before anchor_date");
  return [prevDate, requireShape("prev_anchor_sha256", f.prev_anchor_sha256, SHA256_HEX)];
}

export function anchorCanonical(f: AnchorCanonicalFields): Uint8Array<ArrayBuffer> {
  const orgId = requireShape("org_id", f.org_id, UUID);
  const anchorDate = requireDate("anchor_date", f.anchor_date);
  const [headSeq, headSha, headKeyId] = anchorHead(f);
  const sinceprev = requireCount("org_entries_since_prev", f.org_entries_since_prev);
  const [prevDate, prevSha] = anchorPrev(f, anchorDate);
  const generatedAt = requireTimestamp("generated_at", f.generated_at);
  // The normalised form is "YYYY-MM-DDT...Z", so its first 10 characters are the UTC date.
  if (generatedAt.slice(0, 10) !== anchorDate) throw new LedgerFormatError("generated_at is not on anchor_date (UTC)");
  return encode([
    "anchor", orgId, anchorDate, headSeq, headSha, headKeyId, sinceprev, prevDate, prevSha, generatedAt,
    requireShape("anchor_key_id", f.anchor_key_id, ANCHOR_KEY_ID),
  ]);
}

/** Lowercase hex SHA-256 (WebCrypto). */
export async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new Uint8Array(bytes)));
  return Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("");
}
