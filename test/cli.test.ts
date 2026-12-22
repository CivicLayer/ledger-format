import { ed25519 } from "@noble/curves/ed25519.js";
import { describe, expect, it } from "vitest";
import { EXPORT_FORMAT, PACK_FORMAT, artifactCanonical, chainCanonical, encodeBase64Url, sha256Hex, verifyLedgerExport } from "../src/index.js";
import { run, type Io } from "../src/run.js";

// Synthetic only. OPERATOR is the key the "endpoint" serves; FORGER is an attacker's own key.
const OPERATOR = new Uint8Array(32).fill(7);
const FORGER = new Uint8Array(32).fill(9);
const id = (n: number): string => `74000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
const ORG = id(1);
const KEY_ID = "k1_" + "ab".repeat(16);
const keyDoc = (seed: Uint8Array, keyId = KEY_ID, org = ORG) => ({
  key_id: keyId, org_id: org, algorithm: "ed25519", public_key: encodeBase64Url(ed25519.getPublicKey(seed)),
  created_at: "2026-10-01T00:00:00.000000+00:00", retired_at: null,
});

async function exportSignedBy(seed: Uint8Array, keyId = KEY_ID): Promise<Record<string, unknown>> {
  const sign = (b: Uint8Array): string => encodeBase64Url(ed25519.sign(b, seed));
  const artifact = {
    artifact_id: id(10), org_id: ORG, principal_email: "principal.one@sandbox.invalid", purpose_code: "marketing_email",
    mechanism: "explicit_form", granted_at: "2026-10-05T09:30:00.000Z", expires_at: null,
    notice_version_id: null, notice_sha256: null, key_id: keyId,
  };
  let recordSig = "A".repeat(86);
  let chainSig = "A".repeat(86);
  let sha = "0".repeat(64);
  try {
    const bytes = artifactCanonical(artifact);
    sha = await sha256Hex(bytes);
    recordSig = sign(bytes);
    chainSig = sign(chainCanonical({ org_id: ORG, seq: 1, record_table: "consent_artifacts", record_id: id(10), record_sha256: sha, prev_chain_sha256: null, key_id: keyId }));
  } catch {
    // A malformed key id cannot be canonicalised; the forged file keeps placeholder signatures.
  }
  return {
    format: EXPORT_FORMAT, org_id: ORG, keys: [keyDoc(seed, keyId)],
    records: [{ kind: "artifact-1.1", fields: artifact, ed25519_sig: recordSig }],
    chain: [{ seq: 1, record_table: "consent_artifacts", record_id: id(10), record_sha256: sha, prev_chain_sha256: null, key_id: keyId, ed25519_sig: chainSig }],
  };
}

function harness(files: Record<string, unknown>, served: Record<string, unknown> = {}) {
  const out: string[] = [];
  const err: string[] = [];
  const fetched: string[] = [];
  const io: Io = {
    readJson: (path) => {
      if (!(path in files)) throw new Error(`cannot read ${path} as JSON`);
      return structuredClone(files[path]);
    },
    fetchText: async (url) => {
      fetched.push(url);
      const keyId = url.split("/").pop() ?? "";
      if (!(keyId in served)) throw new Error("key not served: HTTP 404");
      return JSON.stringify(served[keyId]);
    },
    out: (line) => out.push(line),
    err: (line) => err.push(line),
  };
  return { io, out, err, fetched };
}

describe("command line", () => {
  it("refuses to run without a named key source", async () => {
    const h = harness({ "e.json": await exportSignedBy(OPERATOR) });
    expect(await run(["e.json"], h.io)).toBe(2);
    expect(h.out).toEqual([]);
  });

  it("refuses two key sources at once, and --origin without --fetch-keys", async () => {
    const h = harness({ "e.json": await exportSignedBy(OPERATOR), "k.json": keyDoc(OPERATOR) });
    expect(await run(["e.json", "--key", "k.json", "--fetch-keys"], h.io)).toBe(2);
    expect(await run(["e.json", "--fetch-keys", "--trust-embedded-keys"], h.io)).toBe(2);
    expect(await run(["e.json", "--key", "k.json", "--origin", "https://example.invalid"], h.io)).toBe(2);
  });

  it("refuses an origin that is not a bare https origin", async () => {
    const h = harness({ "e.json": await exportSignedBy(OPERATOR) });
    for (const origin of ["http://app.consentos.in", "https://host#", "https://host/path", "https://user@host", "host"]) {
      expect(await run(["e.json", "--fetch-keys", "--origin", origin], h.io), origin).toBe(2);
    }
    expect(h.fetched).toEqual([]);
  });

  it("verifies a genuine export against a saved key and names the organisation", async () => {
    const h = harness({ "e.json": await exportSignedBy(OPERATOR), "k.json": keyDoc(OPERATOR) });
    expect(await run(["e.json", "--key", "k.json"], h.io)).toBe(0);
    expect(h.out.join("\n")).toContain(`organisation id  ${ORG}`);
  });

  it("does not verify a forged export against the saved key, whatever keys the file carries", async () => {
    const h = harness({ "e.json": await exportSignedBy(FORGER), "k.json": keyDoc(OPERATOR) });
    expect(await run(["e.json", "--key", "k.json"], h.io)).toBe(1);
  });

  it("does not verify a forged export with --fetch-keys when the endpoint serves the real key", async () => {
    const h = harness({ "e.json": await exportSignedBy(FORGER) }, { [KEY_ID]: keyDoc(OPERATOR) });
    expect(await run(["e.json", "--fetch-keys"], h.io)).toBe(1);
    expect(h.fetched).toEqual([`https://app.consentos.in/.well-known/consentos-ledger-keys/${KEY_ID}`]);
  });

  it("does not fall back to the file's keys when its key ids are malformed and nothing can be fetched", async () => {
    const forged = await exportSignedBy(FORGER, "evil");
    const h = harness({ "e.json": forged });
    expect(await run(["e.json", "--fetch-keys"], h.io)).toBe(1);
    expect(h.fetched).toEqual([]);
    expect(h.out.join("\n")).not.toContain("verified for");
  });

  it("does not fall back to the file's keys when the file names no key at all", async () => {
    const h = harness({ "e.json": { format: EXPORT_FORMAT, org_id: ORG, keys: [keyDoc(FORGER)], records: [], chain: [] } });
    expect(await run(["e.json", "--fetch-keys"], h.io)).toBe(1);
  });

  it("labels a pass under embedded keys as self-consistent only", async () => {
    const h = harness({ "e.json": await exportSignedBy(FORGER) });
    expect(await run(["e.json", "--trust-embedded-keys"], h.io)).toBe(0);
    const text = h.out.join("\n");
    expect(text).toContain("NOT who produced it");
    expect(text).toContain("does not show who produced it");
    expect(text).not.toContain("Export verified");
  });

  it("prints the organisation, key and issue time of a verified pack, and nothing from a failed one", async () => {
    const manifest = JSON.stringify({ pack_id: id(70), org_id: ORG, key_id: KEY_ID, issued_at: "2026-12-01T06:00:00.000Z" });
    const bytes = new TextEncoder().encode(`${PACK_FORMAT}\n${manifest}`);
    const pack = {
      format: PACK_FORMAT, manifest_canonical: manifest, manifest_sha256: await sha256Hex(bytes), key_id: KEY_ID,
      ed25519_sig: encodeBase64Url(ed25519.sign(bytes, OPERATOR)), public_key_path: `/.well-known/consentos-ledger-keys/${KEY_ID}`,
    };
    const good = harness({ "p.json": pack, "k.json": keyDoc(OPERATOR) });
    expect(await run(["p.json", "--key", "k.json"], good.io)).toBe(0);
    expect(good.out.join("\n")).toContain(`organisation id  ${ORG}`);
    expect(good.out.join("\n")).toContain("issued at        2026-12-01T06:00:00.000Z");
    const bad = harness({ "p.json": pack, "k.json": keyDoc(FORGER) });
    expect(await run(["p.json", "--key", "k.json"], bad.io)).toBe(1);
    expect(bad.out.join("\n")).not.toContain("organisation id");
    expect(await run(["p.json", "--trust-embedded-keys"], bad.io)).toBe(2);
  });
});

describe("export hardening", () => {
  it("treats a prototype key used as a record kind as a failed check, not a throw", async () => {
    for (const kind of ["__proto__", "constructor", "toString", 7, null]) {
      const doc = await exportSignedBy(OPERATOR);
      (doc.records as Record<string, unknown>[])[0].kind = kind;
      const verdict = await verifyLedgerExport(doc);
      expect(verdict.verified).toBe(false);
      expect(verdict.results.some((r) => r.reason === "malformed_record")).toBe(true);
    }
  });

  it("fails a chain row signed under a different key id than its record", async () => {
    const other = "k1_" + "cd".repeat(16);
    const doc = await exportSignedBy(OPERATOR);
    const row = (doc.chain as Record<string, unknown>[])[0];
    row.key_id = other;
    row.ed25519_sig = encodeBase64Url(ed25519.sign(chainCanonical({
      org_id: ORG, seq: 1, record_table: "consent_artifacts", record_id: id(10),
      record_sha256: row.record_sha256 as string, prev_chain_sha256: null, key_id: other,
    }), OPERATOR));
    (doc.keys as unknown[]).push(keyDoc(OPERATOR, other));
    const verdict = await verifyLedgerExport(doc);
    expect(verdict.results.some((r) => r.reason === "chain_key_differs")).toBe(true);
    expect(verdict.verified).toBe(false);
  });

  it("fails a record that two chain rows cover", async () => {
    const doc = await exportSignedBy(OPERATOR);
    const first = (doc.chain as Record<string, unknown>[])[0];
    const prev = await sha256Hex(chainCanonical({
      org_id: ORG, seq: 1, record_table: "consent_artifacts", record_id: id(10),
      record_sha256: first.record_sha256 as string, prev_chain_sha256: null, key_id: KEY_ID,
    }));
    const second = { org_id: ORG, seq: 2, record_table: "consent_artifacts" as const, record_id: id(10), record_sha256: first.record_sha256 as string, prev_chain_sha256: prev, key_id: KEY_ID };
    (doc.chain as unknown[]).push({ ...second, ed25519_sig: encodeBase64Url(ed25519.sign(chainCanonical(second), OPERATOR)) });
    const verdict = await verifyLedgerExport(doc);
    expect(verdict.results.some((r) => r.reason === "record_chained_twice")).toBe(true);
    expect(verdict.verified).toBe(false);
  });
});
