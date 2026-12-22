// Ledger schema 1.2 (language-aware grants): the byte formats a 1.2 record is
// signed over, and the language evidence the grant event carries.
//
//   Evidence bytes  = "consentos-language-evidence-1.2\n" + JSON.stringify of
//                     29 strings: a tag, then the 28 values in
//                     LANGUAGE_EVIDENCE_KEYS order. The operator's database
//                     rebuilds the same bytes, so every value is ASCII without a quote or a
//                     backslash (the shapes below) and arrays are comma-joined.
//   1.2 records     = "consentos-ledger-1.2\n" + JSON.stringify of strings.
//                     The grant event signs the evidence hash; the artifact
//                     signs the evidence hash AND its grant event id, so
//                     neither can be swapped for another. A withdrawal signs
//                     the original grant event id and that evidence hash.
//   Chain rows      = unchanged (canonical.ts chainCanonical): they
//                     cover the 1.2 records' hashes.
//
// No dependencies beyond canonical.ts.

import {
  KEY_ID,
  LedgerFormatError,
  SHA256_HEX,
  SIGNED_WITHDRAWAL_ACTORS,
  SIGNED_WITHDRAWAL_MECHANISM,
  UUID,
  encodeFields,
  requireNonEmpty,
  requireShape,
  requireTimestamp,
  sha256Hex,
} from "./canonical.js";

export const LEDGER_PREFIX_1_2 = "consentos-ledger-1.2\n";
export const LEDGER_SCHEMA_VERSION_1_2 = "1.2";
export const LANGUAGE_EVIDENCE_PREFIX = "consentos-language-evidence-1.2\n";
/** The mechanisms a 1.2 grant may be collected through (a form or an API call). */
export const GRANT_12_MECHANISMS: readonly string[] = ["explicit_form", "api_call"];

export const LANGUAGE_EVIDENCE_KEYS = [
  "language", "elected_language", "notice_version_id", "notice_version", "notice_revision_id", "notice_sha256",
  "request_version_id", "request_version", "request_revision_id", "request_sha256", "publication_id",
  "notice_approval_ids", "request_approval_ids", "approver_refs", "approval_times", "approval_manifest_sha256",
  "selection_attempt_id", "availability", "unavailable_components", "limitation_shown", "limitation_message_version",
  "limitation_message_sha256", "alternative_language_explicitly_chosen", "presentation_source",
  "presentation_receipt_sha256", "presented_at", "renderer_version", "ui_copy_version",
] as const;

export type LanguageEvidence = {
  readonly language: string;
  readonly elected_language: string;
  readonly notice_version_id: string;
  readonly notice_version: number;
  readonly notice_revision_id: string;
  readonly notice_sha256: string;
  readonly request_version_id: string;
  readonly request_version: number;
  readonly request_revision_id: string;
  readonly request_sha256: string;
  readonly publication_id: string;
  readonly notice_approval_ids: readonly string[];
  readonly request_approval_ids: readonly string[];
  readonly approver_refs: readonly string[];
  readonly approval_times: readonly string[];
  readonly approval_manifest_sha256: string;
  readonly selection_attempt_id: string;
  readonly availability: "available" | "unavailable";
  readonly unavailable_components: readonly ("notice" | "request")[];
  readonly limitation_shown: boolean;
  readonly limitation_message_version: string;
  readonly limitation_message_sha256: string;
  readonly alternative_language_explicitly_chosen: boolean;
  readonly presentation_source: "hosted" | "customer_attested";
  readonly presentation_receipt_sha256: string;
  readonly presented_at: string;
  readonly renderer_version: string;
  readonly ui_copy_version: string;
};

const TAG = /^[a-z]{2,3}(-[A-Z][a-z]{3})?$/;
const TOKEN = /^[a-zA-Z0-9._-]{1,64}$/;
const POSINT = /^[1-9][0-9]{0,8}$/;
const EVIDENCE_TIMESTAMP = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?(Z|[+-][0-9]{2}:[0-9]{2})$/;

type Obj = Record<string, unknown>;

function field(name: string, ok: boolean): void {
  if (!ok) throw new LedgerFormatError(`language_evidence ${name} is malformed`);
}

function str(e: Obj, name: string, shape: RegExp): string {
  const v = e[name];
  field(name, typeof v === "string" && shape.test(v));
  return v as string;
}

function posInt(e: Obj, name: string): string {
  const v = e[name];
  field(name, typeof v === "number" && Number.isSafeInteger(v) && POSINT.test(String(v)));
  return String(v);
}

function bool(e: Obj, name: string): boolean {
  field(name, typeof e[name] === "boolean");
  return e[name] as boolean;
}

function list(e: Obj, name: string, shape: RegExp, min: number, max: number): string {
  const v = e[name];
  field(name, Array.isArray(v) && v.length >= min && v.length <= max && v.every((x) => typeof x === "string" && shape.test(x)));
  return (v as string[]).join(",");
}

function checkKeys(e: unknown): Obj {
  field("object", typeof e === "object" && e !== null && !Array.isArray(e));
  const o = e as Obj;
  const keys = Object.keys(o);
  field("keys", keys.length === LANGUAGE_EVIDENCE_KEYS.length && LANGUAGE_EVIDENCE_KEYS.every((k) => keys.includes(k)));
  return o;
}

/** The limitation fields agree with each other (spec 3.3); mirrored by the database's shape check. */
function checkConsistency(e: Obj): void {
  const unavailable = e.availability === "unavailable";
  field("limitation fields",
    unavailable === e.limitation_shown && e.limitation_shown === e.alternative_language_explicitly_chosen
    && unavailable === ((e.unavailable_components as unknown[]).length > 0)
    && (e.language === e.elected_language) === !unavailable
    && new Set(e.unavailable_components as string[]).size === (e.unavailable_components as string[]).length);
}

/**
 * The evidence bytes. Throws LedgerFormatError (naming the field, never its
 * value) for anything the database's own shape check would refuse.
 */
export function languageEvidenceCanonical(evidence: LanguageEvidence, opts: { skipConsistency?: boolean } = {}): Uint8Array<ArrayBuffer> {
  const e = checkKeys(evidence);
  const values = [
    str(e, "language", TAG), str(e, "elected_language", TAG),
    str(e, "notice_version_id", UUID), posInt(e, "notice_version"), str(e, "notice_revision_id", UUID), str(e, "notice_sha256", SHA256_HEX),
    str(e, "request_version_id", UUID), posInt(e, "request_version"), str(e, "request_revision_id", UUID), str(e, "request_sha256", SHA256_HEX),
    str(e, "publication_id", UUID),
    list(e, "notice_approval_ids", UUID, 1, 32), list(e, "request_approval_ids", UUID, 1, 32),
    list(e, "approver_refs", UUID, 2, 64), list(e, "approval_times", EVIDENCE_TIMESTAMP, 2, 64),
    str(e, "approval_manifest_sha256", SHA256_HEX), str(e, "selection_attempt_id", UUID),
    str(e, "availability", /^(available|unavailable)$/), list(e, "unavailable_components", /^(notice|request)$/, 0, 2),
    String(bool(e, "limitation_shown")), str(e, "limitation_message_version", TOKEN), str(e, "limitation_message_sha256", SHA256_HEX),
    String(bool(e, "alternative_language_explicitly_chosen")), str(e, "presentation_source", /^(hosted|customer_attested)$/),
    str(e, "presentation_receipt_sha256", SHA256_HEX), str(e, "presented_at", EVIDENCE_TIMESTAMP),
    str(e, "renderer_version", TOKEN), str(e, "ui_copy_version", TOKEN),
  ];
  if (opts.skipConsistency !== true) checkConsistency(e);
  return encodeFields(LANGUAGE_EVIDENCE_PREFIX, ["language-evidence", ...values]);
}

/** Lowercase hex SHA-256 of the evidence bytes: language_evidence_sha256. */
export async function languageEvidenceSha256(evidence: LanguageEvidence): Promise<string> {
  return sha256Hex(languageEvidenceCanonical(evidence));
}

/** The evidence if it is exactly well-formed, else null. For readers of stored rows. */
export function parseLanguageEvidence(value: unknown): LanguageEvidence | null {
  try {
    languageEvidenceCanonical(value as LanguageEvidence);
    return value as LanguageEvidence;
  } catch (error) {
    if (error instanceof LedgerFormatError) return null;
    throw error;
  }
}

function encode12(fields: readonly string[]): Uint8Array<ArrayBuffer> {
  return encodeFields(LEDGER_PREFIX_1_2, fields);
}

export type Artifact12CanonicalFields = {
  readonly artifact_id: string;
  readonly org_id: string;
  readonly principal_email: string;
  readonly purpose_code: string;
  readonly mechanism: string;
  readonly granted_at: string;
  readonly expires_at: string | null;
  readonly notice_version_id: string;
  readonly notice_sha256: string;
  /** The keyed grant event this artifact is bound to. */
  readonly grant_event_id: string;
  readonly language_evidence_sha256: string;
  readonly key_id: string;
};

export type Event12CanonicalFields = {
  readonly event_id: string;
  readonly artifact_id: string;
  readonly org_id: string;
  readonly mechanism: string;
  readonly created_at: string;
  readonly language_evidence_sha256: string;
  readonly key_id: string;
};

export type Withdrawal12CanonicalFields = {
  readonly event_id: string;
  readonly artifact_id: string;
  readonly org_id: string;
  readonly actor: string;
  readonly mechanism: string;
  readonly requested_at: string;
  readonly created_at: string;
  readonly original_grant_event_id: string;
  readonly language_evidence_sha256: string;
  readonly key_id: string;
};

function grantMechanism(value: unknown): string {
  const mechanism = requireNonEmpty("mechanism", value);
  if (!GRANT_12_MECHANISMS.includes(mechanism)) throw new LedgerFormatError("mechanism is not a 1.2 grant mechanism");
  return mechanism;
}

/** A 1.2 grant artifact: bound to a notice version, to its grant event and to the evidence hash. */
export function artifactCanonicalV12(f: Artifact12CanonicalFields): Uint8Array<ArrayBuffer> {
  return encode12([
    "artifact",
    requireShape("artifact_id", f.artifact_id, UUID),
    requireShape("org_id", f.org_id, UUID),
    requireNonEmpty("principal_email", f.principal_email),
    requireNonEmpty("purpose_code", f.purpose_code),
    grantMechanism(f.mechanism),
    requireTimestamp("granted_at", f.granted_at),
    f.expires_at === null ? "" : requireTimestamp("expires_at", f.expires_at),
    LEDGER_SCHEMA_VERSION_1_2,
    requireShape("notice_version_id", f.notice_version_id, UUID),
    requireShape("notice_sha256", f.notice_sha256, SHA256_HEX),
    requireShape("grant_event_id", f.grant_event_id, UUID),
    requireShape("language_evidence_sha256", f.language_evidence_sha256, SHA256_HEX),
    requireShape("key_id", f.key_id, KEY_ID),
  ]);
}

/** The keyed 1.2 grant event: its type and actor are fixed, and it signs the evidence hash. */
export function eventCanonicalV12(f: Event12CanonicalFields): Uint8Array<ArrayBuffer> {
  return encode12([
    "event",
    requireShape("event_id", f.event_id, UUID),
    requireShape("artifact_id", f.artifact_id, UUID),
    requireShape("org_id", f.org_id, UUID),
    "granted",
    "data_fiduciary",
    grantMechanism(f.mechanism),
    requireTimestamp("created_at", f.created_at),
    requireShape("language_evidence_sha256", f.language_evidence_sha256, SHA256_HEX),
    requireShape("key_id", f.key_id, KEY_ID),
  ]);
}

/** A signed withdrawal of a 1.2 grant: it names the original grant event and that grant's evidence hash. */
export function withdrawalCanonicalV12(f: Withdrawal12CanonicalFields): Uint8Array<ArrayBuffer> {
  const actor = requireNonEmpty("actor", f.actor);
  if (!SIGNED_WITHDRAWAL_ACTORS.includes(actor)) throw new LedgerFormatError("actor is not a signed withdrawal actor");
  if (requireNonEmpty("mechanism", f.mechanism) !== SIGNED_WITHDRAWAL_MECHANISM) {
    throw new LedgerFormatError("mechanism is not the signed withdrawal mechanism");
  }
  const requestedAt = requireTimestamp("requested_at", f.requested_at);
  const createdAt = requireTimestamp("created_at", f.created_at);
  if (Date.parse(requestedAt) > Date.parse(createdAt)) throw new LedgerFormatError("requested_at is after created_at");
  return encode12([
    "withdrawal",
    requireShape("event_id", f.event_id, UUID),
    requireShape("artifact_id", f.artifact_id, UUID),
    requireShape("org_id", f.org_id, UUID),
    actor,
    SIGNED_WITHDRAWAL_MECHANISM,
    requestedAt,
    createdAt,
    requireShape("original_grant_event_id", f.original_grant_event_id, UUID),
    requireShape("language_evidence_sha256", f.language_evidence_sha256, SHA256_HEX),
    requireShape("key_id", f.key_id, KEY_ID),
  ]);
}
