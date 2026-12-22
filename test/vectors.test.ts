import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  LedgerFormatError,
  anchorCanonical,
  artifactCanonical,
  artifactCanonicalV12,
  chainCanonical,
  eventCanonical,
  eventCanonicalV12,
  importCanonical,
  languageEvidenceCanonical,
  sha256Hex,
  withdrawalCanonical,
  withdrawalCanonicalV12,
} from "../src/index.js";

type Vector = { id: string; kind: string; input: Record<string, unknown>; canonical_hex?: string; canonical_utf8?: string; sha256?: string };
type Build = (input: never) => Uint8Array;

const BUILD: Record<string, Build> = {
  "artifact-1.1": artifactCanonical as Build,
  "event-1.1": eventCanonical as Build,
  "withdrawal-1.1": withdrawalCanonical as Build,
  "import-1.1": importCanonical as Build,
  chain: chainCanonical as Build,
  anchor: anchorCanonical as Build,
  "language-evidence-1.2": languageEvidenceCanonical as Build,
  "artifact-1.2": artifactCanonicalV12 as Build,
  "event-1.2": eventCanonicalV12 as Build,
  "withdrawal-1.2": withdrawalCanonicalV12 as Build,
};

const doc = JSON.parse(readFileSync(new URL("../spec/vectors/ledger-vectors-1.json", import.meta.url), "utf8")) as {
  format: string; positive: Vector[]; negative: Vector[];
};
const hex = (bytes: Uint8Array): string => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");

describe("published test vectors", () => {
  it("is the vector format this verifier was built for", () => {
    expect(doc.format).toBe("consentos-ledger-vectors-1");
    expect(doc.positive.length).toBeGreaterThan(0);
    expect(doc.negative.length).toBeGreaterThan(0);
  });

  it.each(doc.positive.map((v) => [v.id, v] as const))("accepts %s with the exact bytes", async (_id, v) => {
    const bytes = BUILD[v.kind](v.input as never);
    expect(hex(bytes)).toBe(v.canonical_hex);
    expect(new TextDecoder().decode(bytes)).toBe(v.canonical_utf8);
    expect(await sha256Hex(bytes)).toBe(v.sha256);
  });

  it.each(doc.negative.map((v) => [v.id, v] as const))("refuses %s", (_id, v) => {
    expect(() => BUILD[v.kind](v.input as never)).toThrow(LedgerFormatError);
  });
});
