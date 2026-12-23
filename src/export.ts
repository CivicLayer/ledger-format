// Verifying an exported chain (SPEC.md section 10).
//
// Total: bad input yields failed or not-checked results, never a throw. Every
// check runs; nothing stops at the first failure. Messages name fields and
// ids, never field values, because a value can be personal data.

import {
  LedgerFormatError,
  UUID,
  artifactCanonical,
  chainCanonical,
  eventCanonical,
  importCanonical,
  sha256Hex,
  withdrawalCanonical,
  type LedgerRecordTable,
} from "./canonical.js";
import {
  artifactCanonicalV12,
  eventCanonicalV12,
  languageEvidenceCanonical,
  withdrawalCanonicalV12,
  type LanguageEvidence,
} from "./canonical-v12.js";
import { verifyEd25519Strict } from "./ed25519.js";
import { selectVerificationKey, type SigningKey } from "./keys.js";

export const EXPORT_FORMAT = "consentos-ledger-export-1";

export type RecordKind =
  | "artifact-1.1" | "event-1.1" | "withdrawal-1.1" | "import-1.1"
  | "artifact-1.2" | "event-1.2" | "withdrawal-1.2";

export type ExportRecord = {
  kind: RecordKind;
  /** The record's fields, named as in SPEC.md sections 5 and 6. */
  fields: Record<string, unknown>;
  /** Unpadded base64url Ed25519 signature over the record's canonical bytes. */
  ed25519_sig: string;
  /** For a 1.2 grant event: the evidence object its language_evidence_sha256 hashes. Optional. */
  language_evidence?: unknown;
};

export type ExportChainRow = {
  seq: number;
  record_table: string;
  record_id: string;
  record_sha256: string;
  prev_chain_sha256: string | null;
  key_id: string;
  ed25519_sig: string;
};

export type LedgerExport = {
  format: typeof EXPORT_FORMAT;
  org_id: string;
  keys: SigningKey[];
  records: ExportRecord[];
  chain: ExportChainRow[];
};

export type CheckStatus = "pass" | "fail" | "not_checked";

export type CheckResult = {
  /** What was checked, e.g. "record signature". */
  check: string;
  /** Which object, e.g. "consent_artifacts <id>" or "chain seq 3". */
  subject: string;
  status: CheckStatus;
  /** A reason code for a fail or not_checked result. Never a field value. */
  reason?: string;
};

export type ExportVerdict = {
  /** True only when no check failed and none was skipped. */
  verified: boolean;
  passed: number;
  failed: number;
  not_checked: number;
  results: CheckResult[];
};

type Builder = (fields: never) => Uint8Array<ArrayBuffer>;

const BUILDERS: Record<RecordKind, Builder> = {
  "artifact-1.1": artifactCanonical as Builder,
  "event-1.1": eventCanonical as Builder,
  "withdrawal-1.1": withdrawalCanonical as Builder,
  "import-1.1": importCanonical as Builder,
  "artifact-1.2": artifactCanonicalV12 as Builder,
  "event-1.2": eventCanonicalV12 as Builder,
  "withdrawal-1.2": withdrawalCanonicalV12 as Builder,
};

/** [table, id field, signing-time field] for each record kind (SPEC.md sections 8.3 and 9.4). */
const PLACEMENT: Record<RecordKind, readonly [LedgerRecordTable, string, string]> = {
  "artifact-1.1": ["consent_artifacts", "artifact_id", "granted_at"],
  "import-1.1": ["consent_artifacts", "artifact_id", "signed_at"],
  "artifact-1.2": ["consent_artifacts", "artifact_id", "granted_at"],
  "event-1.1": ["consent_events", "event_id", "created_at"],
  "withdrawal-1.1": ["consent_events", "event_id", "created_at"],
  "event-1.2": ["consent_events", "event_id", "created_at"],
  "withdrawal-1.2": ["consent_events", "event_id", "created_at"],
};

const CHECKED_TABLES: readonly string[] = ["consent_artifacts", "consent_events"];
const RESERVED_TABLES: readonly string[] = [
  "parental_diligence_attempts", "parental_diligence_decisions", "parental_child_grant_links", "child_purpose_policies",
];

type VerifiedRecord = {
  readonly record: ExportRecord;
  readonly sha256: string;
  readonly signedAt: string;
};

type Sink = (check: string, subject: string, status: CheckStatus, reason?: string) => void;

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

const text = (value: unknown): string | null => (typeof value === "string" && value !== "" ? value : null);

function keyFor(
  keys: readonly SigningKey[], orgId: string, keyId: unknown, signedAt: string
): { key: SigningKey } | { reason: string } {
  const selection = selectVerificationKey(keys, { org_id: orgId, key_id: text(keyId), signed_at: signedAt });
  return selection.status === "selected" ? { key: selection.key } : { reason: selection.reason };
}

async function verifyRecord(
  record: ExportRecord, index: number, doc: LedgerExport, sink: Sink
): Promise<[string, VerifiedRecord] | null> {
  if (!isObject(record) || !isObject(record.fields) || typeof record.kind !== "string" || !Object.hasOwn(BUILDERS, record.kind)) {
    sink("record shape", `record #${index + 1}`, "fail", "malformed_record");
    return null;
  }
  const [table, idField, timeField] = PLACEMENT[record.kind];
  const id = text(record.fields[idField]);
  const subject = `${table} ${id !== null && UUID.test(id) ? id : `#${index + 1}`}`;

  let bytes: Uint8Array<ArrayBuffer>;
  try {
    bytes = BUILDERS[record.kind](record.fields as never);
  } catch (error) {
    // A LedgerFormatError message names the field, never its value.
    sink("record fields", subject, "fail", error instanceof LedgerFormatError ? error.message : "malformed_record");
    return null;
  }
  sink("record fields", subject, "pass");

  if (record.fields.org_id !== doc.org_id) sink("record organisation", subject, "fail", "org_mismatch");
  else sink("record organisation", subject, "pass");

  const signedAt = record.fields[timeField] as string;
  const chosen = keyFor(doc.keys, doc.org_id, record.fields.key_id, signedAt);
  if ("reason" in chosen) sink("record signature", subject, "fail", chosen.reason);
  else if (await verifyEd25519Strict(chosen.key.public_key, record.ed25519_sig, bytes)) sink("record signature", subject, "pass");
  else sink("record signature", subject, "fail", "signature_invalid");

  return [`${table} ${id}`, { record, sha256: await sha256Hex(bytes), signedAt }];
}

async function verifyEvidence(records: ReadonlyMap<string, VerifiedRecord>, sink: Sink): Promise<void> {
  for (const [subject, { record }] of records) {
    if (record.kind === "event-1.2" && record.language_evidence !== undefined) {
      let reason: string | undefined;
      try {
        const hash = await sha256Hex(languageEvidenceCanonical(record.language_evidence as LanguageEvidence));
        if (hash !== record.fields.language_evidence_sha256) reason = "evidence_hash_differs";
      } catch (error) {
        reason = error instanceof LedgerFormatError ? error.message : "malformed_evidence";
      }
      sink("language evidence hash", subject, reason === undefined ? "pass" : "fail", reason);
    }
    if (record.kind === "event-1.2" && record.language_evidence === undefined) {
      sink("language evidence hash", subject, "not_checked", "evidence_not_supplied");
    }
    if (record.kind === "artifact-1.2") {
      const event = records.get(`consent_events ${typeof record.fields.grant_event_id === "string" ? record.fields.grant_event_id : ""}`);
      if (event === undefined) {
        sink("grant event binding", subject, "not_checked", "grant_event_not_supplied");
      } else {
        const bound = event.record.kind === "event-1.2"
          && event.record.fields.artifact_id === record.fields.artifact_id
          && event.record.fields.language_evidence_sha256 === record.fields.language_evidence_sha256;
        sink("grant event binding", subject, bound ? "pass" : "fail", bound ? undefined : "grant_event_mismatch");
      }
    }
    if (record.kind === "withdrawal-1.2") {
      // A withdrawal must point at the grant event of the same artifact and carry that event's evidence hash.
      const grantId = record.fields.original_grant_event_id;
      const grant = records.get(`consent_events ${typeof grantId === "string" ? grantId : ""}`);
      if (grant === undefined) {
        sink("withdrawal grant binding", subject, "not_checked", "grant_event_not_supplied");
      } else {
        const reason = grant.record.kind !== "event-1.2" || grant.record.fields.artifact_id !== record.fields.artifact_id
          ? "withdrawal_grant_differs"
          : grant.record.fields.language_evidence_sha256 !== record.fields.language_evidence_sha256
            ? "withdrawal_evidence_differs"
            : undefined;
        sink("withdrawal grant binding", subject, reason === undefined ? "pass" : "fail", reason);
      }
    }
  }
}

function chainRowShape(row: unknown): row is ExportChainRow {
  return isObject(row) && typeof row.seq === "number" && typeof row.record_table === "string"
    && typeof row.record_id === "string" && typeof row.record_sha256 === "string"
    && (row.prev_chain_sha256 === null || typeof row.prev_chain_sha256 === "string")
    && typeof row.key_id === "string" && typeof row.ed25519_sig === "string";
}

async function verifyChain(doc: LedgerExport, records: ReadonlyMap<string, VerifiedRecord>, sink: Sink): Promise<Set<string>> {
  const covered = new Set<string>();
  const seenSeq = new Set<number>();
  let previousSha: string | null = null;
  let previousKnown = true;
  let expectedSeq = 1;

  for (const [index, row] of doc.chain.entries()) {
    if (!chainRowShape(row)) {
      sink("chain row shape", `chain row #${index + 1}`, "fail", "malformed_chain_row");
      previousKnown = false;
      expectedSeq += 1;
      continue;
    }
    const subject = `chain seq ${row.seq}`;
    sink("chain sequence", subject, row.seq === expectedSeq ? "pass" : "fail", row.seq === expectedSeq ? undefined : "sequence_gap");
    expectedSeq = row.seq + 1;

    if (!previousKnown) sink("chain link", subject, "not_checked", "previous_row_unusable");
    else if (row.prev_chain_sha256 === previousSha) sink("chain link", subject, "pass");
    else sink("chain link", subject, "fail", "previous_hash_differs");

    if (seenSeq.has(row.seq)) sink("chain sequence unique", subject, "fail", "duplicate_sequence");
    seenSeq.add(row.seq);

    const recordKey = `${row.record_table} ${row.record_id}`;
    const record = records.get(recordKey);
    if (covered.has(recordKey)) sink("record chained once", subject, "fail", "record_chained_twice");
    covered.add(recordKey);
    if (record !== undefined) {
      const sameKey = record.record.fields.key_id === row.key_id;
      sink("chain key matches record key", subject, sameKey ? "pass" : "fail", sameKey ? undefined : "chain_key_differs");
    }
    if (RESERVED_TABLES.includes(row.record_table)) sink("chain record hash", subject, "not_checked", "reserved_record_kind");
    else if (!CHECKED_TABLES.includes(row.record_table)) sink("chain record hash", subject, "fail", "unknown_record_table");
    else if (record === undefined) sink("chain record hash", subject, "not_checked", "record_not_supplied");
    else if (record.sha256 === row.record_sha256) sink("chain record hash", subject, "pass");
    else sink("chain record hash", subject, "fail", "record_hash_differs");

    let bytes: Uint8Array<ArrayBuffer> | null = null;
    try {
      bytes = chainCanonical({
        org_id: doc.org_id, seq: row.seq, record_table: row.record_table as LedgerRecordTable, record_id: row.record_id,
        record_sha256: row.record_sha256, prev_chain_sha256: row.prev_chain_sha256, key_id: row.key_id,
      });
    } catch (error) {
      sink("chain row fields", subject, "fail", error instanceof LedgerFormatError ? error.message : "malformed_chain_row");
    }
    if (bytes === null) {
      previousKnown = false;
      continue;
    }
    previousSha = await sha256Hex(bytes);
    previousKnown = true;

    if (record === undefined) {
      // The key's validity window is judged at the covered record's signing time, which is not available.
      sink("chain row signature", subject, "not_checked", "signing_time_unknown");
      continue;
    }
    const chosen = keyFor(doc.keys, doc.org_id, row.key_id, record.signedAt);
    if ("reason" in chosen) sink("chain row signature", subject, "fail", chosen.reason);
    else if (await verifyEd25519Strict(chosen.key.public_key, row.ed25519_sig, bytes)) sink("chain row signature", subject, "pass");
    else sink("chain row signature", subject, "fail", "signature_invalid");
  }
  return covered;
}

function shapeProblem(doc: unknown): string | null {
  if (!isObject(doc)) return "not_an_object";
  if (doc.format !== EXPORT_FORMAT) return "unknown_format";
  if (typeof doc.org_id !== "string" || !UUID.test(doc.org_id)) return "malformed_org_id";
  if (!Array.isArray(doc.keys) || !Array.isArray(doc.records) || !Array.isArray(doc.chain)) return "missing_list";
  return null;
}

/**
 * Checks every record and chain row of an export against the keys supplied
 * with it. The caller decides where the keys come from; see README.md on why
 * that choice matters.
 */
export async function verifyLedgerExport(input: unknown): Promise<ExportVerdict> {
  const results: CheckResult[] = [];
  const sink: Sink = (check, subject, status, reason) => {
    results.push(reason === undefined ? { check, subject, status } : { check, subject, status, reason });
  };

  const problem = shapeProblem(input);
  if (problem !== null) {
    sink("export shape", "export", "fail", problem);
  } else {
    const doc = input as LedgerExport;
    sink("export shape", "export", "pass");
    const records = new Map<string, VerifiedRecord>();
    for (const [index, record] of doc.records.entries()) {
      const verified = await verifyRecord(record, index, doc, sink);
      if (verified === null) continue;
      if (records.has(verified[0])) sink("record uniqueness", verified[0], "fail", "duplicate_record");
      else records.set(verified[0], verified[1]);
    }
    await verifyEvidence(records, sink);
    const covered = await verifyChain(doc, records, sink);
    if (doc.chain.length === 0) sink("chain present", "export", "not_checked", "no_chain_rows");
    for (const key of records.keys()) {
      if (!covered.has(key)) sink("record in chain", key, "not_checked", "no_chain_row_supplied");
    }
  }

  const count = (status: CheckStatus): number => results.filter((r) => r.status === status).length;
  const failed = count("fail");
  const notChecked = count("not_checked");
  return { verified: failed === 0 && notChecked === 0, passed: count("pass"), failed, not_checked: notChecked, results };
}
