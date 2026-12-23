import { ed25519 } from "@noble/curves/ed25519.js";
import { describe, expect, it } from "vitest";
import {
  EXPORT_FORMAT,
  PACK_FORMAT,
  artifactCanonical,
  artifactCanonicalV12,
  chainCanonical,
  encodeBase64Url,
  eventCanonical,
  eventCanonicalV12,
  languageEvidenceCanonical,
  sha256Hex,
  verifyEd25519Strict,
  verifyEvidencePack,
  verifyLedgerExport,
  withdrawalCanonical,
  withdrawalCanonicalV12,
  type ExportChainRow,
  type ExportRecord,
  type LedgerExport,
  type LedgerRecordTable,
  type SigningKey,
} from "../src/index.js";

// Everything here is synthetic. The private key is generated from a fixed test
// seed inside this file and signs nothing outside these tests.
const SEED = new Uint8Array(32).fill(7);
const PUBLIC = encodeBase64Url(ed25519.getPublicKey(SEED));
const sign = (bytes: Uint8Array): string => encodeBase64Url(ed25519.sign(bytes, SEED));

const id = (n: number): string => `74000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
const hash = (c: string): string => c.repeat(64);
const ORG = id(1);
const KEY_ID = "k1_" + "ab".repeat(16);
const KEY: SigningKey = {
  key_id: KEY_ID, org_id: ORG, algorithm: "ed25519", public_key: PUBLIC,
  created_at: "2026-10-01T00:00:00.000000+00:00", retired_at: null,
};

const EVIDENCE = {
  language: "en", elected_language: "en",
  notice_version_id: id(20), notice_version: 1, notice_revision_id: id(21), notice_sha256: hash("a"),
  request_version_id: id(22), request_version: 1, request_revision_id: id(23), request_sha256: hash("b"),
  publication_id: id(24), notice_approval_ids: [id(40), id(41)], request_approval_ids: [id(42)],
  approver_refs: [id(50), id(51)], approval_times: ["2026-10-16T15:00:00Z", "2026-10-16T15:01:00Z"],
  approval_manifest_sha256: hash("c"), selection_attempt_id: id(60), availability: "available",
  unavailable_components: [], limitation_shown: false, limitation_message_version: "limitation.en.1",
  limitation_message_sha256: hash("d"), alternative_language_explicitly_chosen: false, presentation_source: "hosted",
  presentation_receipt_sha256: hash("e"), presented_at: "2026-10-17T05:00:00.000Z",
  renderer_version: "notice-render.1", ui_copy_version: "notice-ui.en.1",
};

type Built = { record: ExportRecord; table: LedgerRecordTable; recordId: string; sha: string };

async function built(kind: ExportRecord["kind"], fields: Record<string, unknown>, bytes: Uint8Array, extra: Partial<ExportRecord> = {}): Promise<Built> {
  const isArtifact = kind.startsWith("artifact") || kind.startsWith("import");
  return {
    record: { kind, fields, ed25519_sig: sign(bytes), ...extra },
    table: isArtifact ? "consent_artifacts" : "consent_events",
    recordId: String(isArtifact ? fields.artifact_id : fields.event_id),
    sha: await sha256Hex(bytes),
  };
}

async function chainOf(items: readonly Built[]): Promise<ExportChainRow[]> {
  const rows: ExportChainRow[] = [];
  let previous: string | null = null;
  for (const [index, item] of items.entries()) {
    const fields = {
      org_id: ORG, seq: index + 1, record_table: item.table, record_id: item.recordId,
      record_sha256: item.sha, prev_chain_sha256: previous, key_id: KEY_ID,
    };
    const bytes = chainCanonical(fields);
    rows.push({ seq: fields.seq, record_table: item.table, record_id: item.recordId, record_sha256: item.sha, prev_chain_sha256: previous, key_id: KEY_ID, ed25519_sig: sign(bytes) });
    previous = await sha256Hex(bytes);
  }
  return rows;
}

async function sampleExport(): Promise<LedgerExport> {
  const artifact = {
    artifact_id: id(10), org_id: ORG, principal_email: "principal.one@sandbox.invalid", purpose_code: "marketing_email",
    mechanism: "explicit_form", granted_at: "2026-10-05T09:30:00.000Z", expires_at: null,
    notice_version_id: id(20), notice_sha256: hash("a"), key_id: KEY_ID,
  };
  const event = {
    event_id: id(30), artifact_id: id(10), org_id: ORG, event_type: "granted", actor: "data_fiduciary",
    mechanism: "explicit_form", created_at: "2026-10-05T09:30:00.250Z", key_id: KEY_ID,
  };
  const withdrawal = {
    event_id: id(31), artifact_id: id(10), org_id: ORG, actor: "data_principal", mechanism: "withdrawal_form",
    requested_at: "2026-11-01T04:00:00.000Z", created_at: "2026-11-01T04:00:01.500Z", key_id: KEY_ID,
  };
  const evidenceSha = await sha256Hex(languageEvidenceCanonical(EVIDENCE as never));
  const artifact12 = {
    artifact_id: id(12), org_id: ORG, principal_email: "principal.three@sandbox.invalid", purpose_code: "marketing_email",
    mechanism: "api_call", granted_at: "2026-10-17T05:00:02.000Z", expires_at: null, notice_version_id: id(20),
    notice_sha256: hash("a"), grant_event_id: id(32), language_evidence_sha256: evidenceSha, key_id: KEY_ID,
  };
  const event12 = {
    event_id: id(32), artifact_id: id(12), org_id: ORG, mechanism: "api_call",
    created_at: "2026-10-17T05:00:02.000Z", language_evidence_sha256: evidenceSha, key_id: KEY_ID,
  };
  const items = [
    await built("artifact-1.1", artifact, artifactCanonical(artifact)),
    await built("event-1.1", event, eventCanonical(event)),
    await built("artifact-1.2", artifact12, artifactCanonicalV12(artifact12)),
    await built("event-1.2", event12, eventCanonicalV12(event12), { language_evidence: EVIDENCE }),
    await built("withdrawal-1.1", withdrawal, withdrawalCanonical(withdrawal)),
  ];
  return { format: EXPORT_FORMAT, org_id: ORG, keys: [KEY], records: items.map((i) => i.record), chain: await chainOf(items) };
}

const clone = <T>(value: T): T => structuredClone(value);
const reasons = (v: { results: { status: string; reason?: string }[] }, status: string): string[] =>
  v.results.filter((r) => r.status === status).map((r) => r.reason ?? "");

describe("verifyLedgerExport", () => {
  it("verifies an untouched export with every check passing and none skipped", async () => {
    const verdict = await verifyLedgerExport(await sampleExport());
    expect(verdict.failed).toBe(0);
    expect(verdict.not_checked).toBe(0);
    expect(verdict.verified).toBe(true);
    expect(verdict.passed).toBeGreaterThan(30);
  });

  it("fails when a signed field is changed", async () => {
    const doc = await sampleExport();
    doc.records[0].fields.purpose_code = "credit_scoring";
    const verdict = await verifyLedgerExport(doc);
    expect(verdict.verified).toBe(false);
    expect(reasons(verdict, "fail")).toEqual(expect.arrayContaining(["signature_invalid", "record_hash_differs"]));
  });

  it("fails when a chain row is removed from the middle", async () => {
    const doc = await sampleExport();
    doc.chain.splice(1, 1);
    const verdict = await verifyLedgerExport(doc);
    expect(reasons(verdict, "fail")).toEqual(expect.arrayContaining(["sequence_gap", "previous_hash_differs"]));
  });

  it("fails when two chain rows are swapped", async () => {
    const doc = await sampleExport();
    [doc.chain[1], doc.chain[2]] = [doc.chain[2], doc.chain[1]];
    expect((await verifyLedgerExport(doc)).verified).toBe(false);
  });

  it("fails when the key belongs to another organisation", async () => {
    const doc = await sampleExport();
    doc.keys = [{ ...KEY, org_id: id(2) }];
    expect(reasons(await verifyLedgerExport(doc), "fail")).toContain("org_mismatch");
  });

  it("fails a record signed before its key existed, and one signed after the key retired", async () => {
    const early = await sampleExport();
    early.keys = [{ ...KEY, created_at: "2026-10-10T00:00:00.000000+00:00" }];
    expect(reasons(await verifyLedgerExport(early), "fail")).toContain("signed_before_key_created");
    const late = await sampleExport();
    late.keys = [{ ...KEY, retired_at: "2026-10-20T00:00:00.000000+00:00" }];
    expect(reasons(await verifyLedgerExport(late), "fail")).toContain("signed_after_key_retired");
  });

  it("fails when the supplied language evidence does not hash to the signed value", async () => {
    const doc = await sampleExport();
    doc.records[3].language_evidence = { ...EVIDENCE, renderer_version: "notice-render.2" };
    expect(reasons(await verifyLedgerExport(doc), "fail")).toContain("evidence_hash_differs");
  });

  it("fails a 1.2 artifact bound to a different grant event's evidence", async () => {
    const doc = await sampleExport();
    doc.records[3].fields.language_evidence_sha256 = hash("9");
    expect(reasons(await verifyLedgerExport(doc), "fail")).toContain("grant_event_mismatch");
  });

  it("reports a missing record as not checked, never as verified", async () => {
    const doc = await sampleExport();
    doc.records.splice(4, 1);
    const verdict = await verifyLedgerExport(doc);
    expect(verdict.failed).toBe(0);
    expect(verdict.verified).toBe(false);
    expect(reasons(verdict, "not_checked")).toEqual(expect.arrayContaining(["record_not_supplied", "signing_time_unknown"]));
  });

  it("reports a reserved record kind as not checked while still checking its place in the chain", async () => {
    const doc = await sampleExport();
    const rows = await chainOf([{ record: doc.records[0], table: "child_purpose_policies", recordId: id(90), sha: hash("7") }]);
    const verdict = await verifyLedgerExport({ ...doc, records: [], chain: rows });
    expect(reasons(verdict, "not_checked")).toContain("reserved_record_kind");
    expect(verdict.results.some((r) => r.check === "chain link" && r.status === "pass")).toBe(true);
  });

  it("never throws and never verifies malformed input", async () => {
    for (const bad of [null, 1, "x", [], {}, { format: EXPORT_FORMAT }, { format: EXPORT_FORMAT, org_id: ORG, keys: [], records: [null, 3, {}], chain: [null, {}] }]) {
      const verdict = await verifyLedgerExport(bad);
      expect(verdict.verified).toBe(false);
    }
  });

  it("never puts a field value in a result", async () => {
    const doc = await sampleExport();
    doc.records[0].fields.principal_email = "";
    const text = JSON.stringify((await verifyLedgerExport(doc)).results);
    expect(text).not.toContain("sandbox.invalid");
  });
});

describe("strict Ed25519", () => {
  it("refuses padding, a wrong length and a non-canonical S", async () => {
    const message = new TextEncoder().encode("consentos-ledger-1.1\n[\"x\"]");
    const good = sign(message);
    expect(await verifyEd25519Strict(PUBLIC, good, message)).toBe(true);
    expect(await verifyEd25519Strict(PUBLIC, good + "==", message)).toBe(false);
    expect(await verifyEd25519Strict(PUBLIC, good.slice(0, 80), message)).toBe(false);
    const raw = ed25519.sign(message, SEED);
    raw[63] |= 0xf0; // pushes S above the group order
    expect(await verifyEd25519Strict(PUBLIC, encodeBase64Url(raw), message)).toBe(false);
  });

  it("refuses the identity point as a public key", async () => {
    const identity = new Uint8Array(32);
    identity[0] = 1;
    const message = new Uint8Array([1]);
    expect(await verifyEd25519Strict(encodeBase64Url(identity), sign(message), message)).toBe(false);
  });
});

describe("1.2 withdrawal binding", () => {
  async function withWithdrawal(change: Record<string, unknown> = {}, includeGrant = true): Promise<LedgerExport> {
    const evidenceSha = await sha256Hex(languageEvidenceCanonical(EVIDENCE as never));
    const artifact12 = {
      artifact_id: id(12), org_id: ORG, principal_email: "principal.three@sandbox.invalid", purpose_code: "marketing_email",
      mechanism: "api_call", granted_at: "2026-10-17T05:00:02.000Z", expires_at: null, notice_version_id: id(20),
      notice_sha256: hash("a"), grant_event_id: id(32), language_evidence_sha256: evidenceSha, key_id: KEY_ID,
    };
    const event12 = {
      event_id: id(32), artifact_id: id(12), org_id: ORG, mechanism: "api_call",
      created_at: "2026-10-17T05:00:02.000Z", language_evidence_sha256: evidenceSha, key_id: KEY_ID,
    };
    const withdrawal12 = {
      event_id: id(33), artifact_id: id(12), org_id: ORG, actor: "data_principal", mechanism: "withdrawal_form",
      requested_at: "2026-11-02T04:00:00.000Z", created_at: "2026-11-02T04:00:01.000Z",
      original_grant_event_id: id(32), language_evidence_sha256: evidenceSha, key_id: KEY_ID, ...change,
    };
    const items = [
      await built("artifact-1.2", artifact12, artifactCanonicalV12(artifact12)),
      ...(includeGrant ? [await built("event-1.2", event12, eventCanonicalV12(event12), { language_evidence: EVIDENCE })] : []),
      await built("withdrawal-1.2", withdrawal12, withdrawalCanonicalV12(withdrawal12 as never)),
    ];
    return { format: EXPORT_FORMAT, org_id: ORG, keys: [KEY], records: items.map((i) => i.record), chain: await chainOf(items) };
  }

  it("passes a withdrawal that names its artifact's grant event and evidence", async () => {
    const verdict = await verifyLedgerExport(await withWithdrawal());
    expect(verdict.verified).toBe(true);
    expect(verdict.results.some((r) => r.check === "withdrawal grant binding" && r.status === "pass")).toBe(true);
  });

  it("fails a correctly signed withdrawal that carries a different evidence hash", async () => {
    const verdict = await verifyLedgerExport(await withWithdrawal({ language_evidence_sha256: hash("9") }));
    expect(reasons(verdict, "fail")).toContain("withdrawal_evidence_differs");
  });

  it("fails a correctly signed withdrawal that names another artifact's grant event", async () => {
    const verdict = await verifyLedgerExport(await withWithdrawal({ artifact_id: id(13) }));
    expect(reasons(verdict, "fail")).toContain("withdrawal_grant_differs");
  });

  it("reports the binding as not checked when the grant event is not supplied", async () => {
    const verdict = await verifyLedgerExport(await withWithdrawal({}, false));
    expect(reasons(verdict, "not_checked")).toContain("grant_event_not_supplied");
    expect(verdict.verified).toBe(false);
  });
});

describe("verifyEvidencePack", () => {
  async function pack(): Promise<Record<string, unknown>> {
    const manifest = JSON.stringify({ pack_id: id(70), org_id: ORG, key_id: KEY_ID, issued_at: "2026-12-01T06:00:00.000Z" });
    const bytes = new TextEncoder().encode(`${PACK_FORMAT}\n${manifest}`);
    return {
      format: PACK_FORMAT, manifest_canonical: manifest, manifest_sha256: await sha256Hex(bytes), key_id: KEY_ID,
      ed25519_sig: sign(bytes), public_key_path: `/.well-known/consentos-ledger-keys/${KEY_ID}`,
    };
  }

  it("verifies an untouched pack and returns its manifest", async () => {
    const verdict = await verifyEvidencePack(await pack(), KEY);
    expect(verdict.verified).toBe(true);
    expect(verdict.manifest?.pack_id).toBe(id(70));
  });

  it("fails a changed manifest and withholds it", async () => {
    const bundle = await pack();
    bundle.manifest_canonical = String(bundle.manifest_canonical).replace("2026-12-01", "2026-12-02");
    const verdict = await verifyEvidencePack(bundle, KEY);
    expect(verdict.verified).toBe(false);
    expect(verdict.manifest).toBeUndefined();
  });

  it("accepts a key created within 120 seconds after the issue time, and no later", async () => {
    const near = await verifyEvidencePack(await pack(), { ...KEY, created_at: "2026-12-01T06:01:59.000000+00:00" });
    expect(near.verified).toBe(true);
    const far = await verifyEvidencePack(await pack(), { ...KEY, created_at: "2026-12-01T06:02:00.000001+00:00" });
    expect(far.verified).toBe(false);
    expect(far.results.some((r) => r.reason === "signed_before_key_created")).toBe(true);
  });

  it("accepts a key created and retired inside the allowance", async () => {
    const key = { ...KEY, created_at: "2026-12-01T06:00:30.000000+00:00", retired_at: "2026-12-01T06:01:30.000000+00:00" };
    expect((await verifyEvidencePack(await pack(), key)).verified).toBe(true);
  });

  it("fails a key document with no retired_at member", async () => {
    const { retired_at: _omitted, ...incomplete } = KEY;
    const verdict = await verifyEvidencePack(await pack(), incomplete);
    expect(verdict.results.some((r) => r.reason === "malformed_timestamp")).toBe(true);
  });

  it("returns a verdict, not a throw, for a key id that cannot be made a string", async () => {
    const bundle = { ...(await pack()), key_id: { toString: null } };
    expect((await verifyEvidencePack(bundle, KEY)).verified).toBe(false);
  });

  it("fails a pack issued after its key retired", async () => {
    const verdict = await verifyEvidencePack(await pack(), { ...KEY, retired_at: "2026-12-01T06:00:00.000000+00:00" });
    expect(verdict.results.some((r) => r.reason === "signed_after_key_retired")).toBe(true);
  });

  it("fails a key published for another organisation", async () => {
    const verdict = await verifyEvidencePack(await pack(), { ...KEY, org_id: id(2) });
    expect(verdict.results.some((r) => r.reason === "org_mismatch")).toBe(true);
  });

  it("fails a manifest whose organisation id is not a plain string", async () => {
    const manifest = JSON.stringify({ pack_id: id(70), org_id: [ORG], key_id: KEY_ID, issued_at: "2026-12-01T06:00:00.000Z" });
    const bytes = new TextEncoder().encode(`${PACK_FORMAT}\n${manifest}`);
    const verdict = await verifyEvidencePack({
      format: PACK_FORMAT, manifest_canonical: manifest, manifest_sha256: await sha256Hex(bytes), key_id: KEY_ID,
      ed25519_sig: sign(bytes), public_key_path: `/.well-known/consentos-ledger-keys/${KEY_ID}`,
    }, KEY);
    expect(verdict.verified).toBe(false);
    expect(verdict.results.some((r) => r.reason === "malformed_manifest")).toBe(true);
  });

  it("never throws on malformed input", async () => {
    expect((await verifyEvidencePack(null, null)).verified).toBe(false);
    expect((await verifyEvidencePack({ format: PACK_FORMAT, manifest_canonical: "{" }, clone(KEY))).verified).toBe(false);
  });
});
