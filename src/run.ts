// The command-line logic, separate from the process wrapper so it can be tested.
//
// A verifier is only as good as the keys it checks against, so this never
// picks a key source silently: the caller must name one.
//   --key <file>            key documents saved earlier (repeatable)
//   --fetch-keys            ask the operator's key endpoint; trusts it for this run
//   --trust-embedded-keys   use the keys inside the export file; shows the file
//                           is self-consistent, not who produced it

import { KEY_ID } from "./canonical.js";
import { EXPORT_FORMAT, verifyLedgerExport, type CheckResult } from "./export.js";
import { KEY_PATH, PACK_FORMAT, verifyEvidencePack } from "./pack.js";

export const DEFAULT_ORIGIN = "https://app.consentos.in";
export const USAGE =
  "usage: consentos-ledger-verify <file.json> (--key <key.json>... | --fetch-keys [--origin <https origin>] | --trust-embedded-keys)\n";
export const MAX_KEY_BYTES = 64 * 1024;

export type Io = {
  readJson: (path: string) => unknown;
  fetchText: (url: string) => Promise<string>;
  out: (line: string) => void;
  err: (line: string) => void;
};

type KeySource = "files" | "fetch" | "embedded";
type Options = { file: string; keyFiles: string[]; source: KeySource; origin: string };

function parseArgs(argv: readonly string[]): Options | null {
  let file = "";
  let origin = DEFAULT_ORIGIN;
  let originGiven = false;
  const keyFiles: string[] = [];
  const flags = new Set<string>();
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--fetch-keys" || arg === "--trust-embedded-keys") flags.add(arg);
    else if (arg === "--key" && argv[i + 1] !== undefined) keyFiles.push(argv[(i += 1)]);
    else if (arg === "--origin" && argv[i + 1] !== undefined) {
      origin = argv[(i += 1)];
      originGiven = true;
    } else if (!arg.startsWith("--") && file === "") file = arg;
    else return null;
  }
  // Exactly one key source.
  const sources = (keyFiles.length > 0 ? 1 : 0) + flags.size;
  if (file === "" || sources !== 1) return null;
  const source: KeySource = keyFiles.length > 0 ? "files" : flags.has("--fetch-keys") ? "fetch" : "embedded";
  if (originGiven && source !== "fetch") return null;
  try {
    const url = new URL(origin);
    if (url.protocol !== "https:" || url.origin !== origin) return null;
  } catch {
    return null;
  }
  return { file, keyFiles, source, origin };
}

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

/** Every key id the document names. Malformed ids are returned too, so they are never silently dropped. */
function keyIdsOf(doc: Record<string, unknown>): { wellFormed: string[]; malformed: number } {
  const ids = new Set<string>();
  let malformed = 0;
  const add = (value: unknown, required: boolean): void => {
    if (typeof value === "string" && KEY_ID.test(value)) ids.add(value);
    else if (required || value !== undefined) malformed += 1;
  };
  if (doc.format === PACK_FORMAT) add(doc.key_id, true);
  for (const item of Array.isArray(doc.records) ? (doc.records as unknown[]) : []) {
    add(isObject(item) && isObject(item.fields) ? item.fields.key_id : undefined, true);
  }
  for (const item of Array.isArray(doc.chain) ? (doc.chain as unknown[]) : []) {
    add(isObject(item) ? item.key_id : undefined, true);
  }
  return { wellFormed: [...ids], malformed };
}

function print(io: Io, results: readonly CheckResult[]): void {
  const label = { pass: "PASS", fail: "FAIL", not_checked: "SKIP" } as const;
  for (const r of results) {
    io.out(`${label[r.status]}  ${r.check}: ${r.subject}${r.reason === undefined ? "" : ` (${r.reason})`}`);
  }
}

async function loadKeys(options: Options, doc: Record<string, unknown>, io: Io): Promise<unknown[] | null> {
  if (options.source === "files") return options.keyFiles.map((path) => io.readJson(path));
  if (options.source === "embedded") return Array.isArray(doc.keys) ? (doc.keys as unknown[]) : [];
  const ids = keyIdsOf(doc);
  if (ids.malformed > 0) {
    io.err(`${ids.malformed} key id(s) in the file are missing or malformed; nothing was fetched`);
    return null;
  }
  const keys: unknown[] = [];
  for (const id of ids.wellFormed) {
    const body = await io.fetchText(options.origin + KEY_PATH + id);
    if (body.length > MAX_KEY_BYTES) throw new Error("key document is too large");
    keys.push(JSON.parse(body));
  }
  return keys;
}

const SOURCE_NOTE: Record<KeySource, string> = {
  files: "NOTE  keys read from the --key files you supplied",
  fetch: "NOTE  keys fetched from the operator's endpoint: this run trusts that endpoint",
  embedded: "NOTE  keys taken from the file itself: a pass shows the file is self-consistent, NOT who produced it",
};

/** Runs the command. Returns the exit code: 0 verified, 1 not verified, 2 could not run. */
export async function run(argv: readonly string[], io: Io): Promise<number> {
  const options = parseArgs(argv);
  if (options === null) {
    io.err(USAGE.trimEnd());
    return 2;
  }
  const doc = io.readJson(options.file);
  if (!isObject(doc)) {
    io.err("the file does not hold a JSON object");
    return 2;
  }
  if (doc.format !== PACK_FORMAT && doc.format !== EXPORT_FORMAT) {
    io.err(`unknown format: expected ${EXPORT_FORMAT} or ${PACK_FORMAT}`);
    return 2;
  }
  if (doc.format === PACK_FORMAT && options.source === "embedded") {
    io.err("an evidence pack carries no key: pass --key key.json or --fetch-keys");
    return 2;
  }
  const keys = await loadKeys(options, doc, io);
  if (keys === null) return 1;
  io.out(SOURCE_NOTE[options.source]);

  if (doc.format === PACK_FORMAT) {
    if (keys.length !== 1) {
      io.err("an evidence pack needs exactly one key");
      return 2;
    }
    const verdict = await verifyEvidencePack(doc, keys[0]);
    print(io, verdict.results);
    if (!verdict.verified || verdict.manifest === undefined) {
      io.out("");
      io.out("NOT verified. Do not rely on this pack.");
      return 1;
    }
    // Shown only after every check passed. These three values were all checked against the key.
    io.out("");
    io.out(`organisation id  ${String(verdict.manifest.org_id)}`);
    io.out(`key id           ${String(verdict.manifest.key_id)}`);
    io.out(`issued at        ${String(verdict.manifest.issued_at)}`);
    io.out("Pack verified for the organisation above. Check that it is the one you expect.");
    return 0;
  }

  // The chosen keys always replace the file's own, even when the list is empty.
  const verdict = await verifyLedgerExport({ ...doc, keys });
  print(io, verdict.results);
  io.out("");
  io.out(`${verdict.passed} passed, ${verdict.failed} failed, ${verdict.not_checked} not checked.`);
  if (!verdict.verified) {
    io.out("NOT verified. Do not rely on this export.");
    return 1;
  }
  io.out(`organisation id  ${String(doc.org_id)}`);
  io.out(options.source === "embedded"
    ? "Self-consistent under the keys inside the file. This does not show who produced it."
    : "Export verified for the organisation above. Check that it is the one you expect.");
  return 0;
}
