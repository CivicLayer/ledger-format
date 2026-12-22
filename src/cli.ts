#!/usr/bin/env node
// consentos-ledger-verify: see run.ts for the arguments and README.md for what a pass means.
// Exit 0: every check passed and none was skipped. Exit 1: not verified. Exit 2: could not run.

import { readFileSync } from "node:fs";
import { MAX_KEY_BYTES, run, type Io } from "./run.js";

class CannotRun extends Error {}

const io: Io = {
  readJson: (path) => {
    try {
      return JSON.parse(readFileSync(path, "utf8")) as unknown;
    } catch {
      throw new CannotRun(`cannot read ${path} as JSON`);
    }
  },
  fetchText: async (url) => {
    const response = await fetch(url, { redirect: "error" });
    if (!response.ok || response.body === null) throw new CannotRun(`key not served: HTTP ${response.status}`);
    // Stop reading once the body passes the cap; a key document is a few hundred bytes.
    const chunks: Uint8Array[] = [];
    let size = 0;
    for await (const chunk of response.body as unknown as AsyncIterable<Uint8Array>) {
      size += chunk.length;
      if (size > MAX_KEY_BYTES) throw new CannotRun("key document is too large");
      chunks.push(chunk);
    }
    return Buffer.concat(chunks).toString("utf8");
  },
  out: (line) => process.stdout.write(`${line}\n`),
  err: (line) => process.stderr.write(`${line}\n`),
};

run(process.argv.slice(2), io).then(
  // exitCode, not exit(): a piped report must drain before the process ends.
  (code) => { process.exitCode = code; },
  (error: unknown) => {
    process.stderr.write(`${error instanceof Error ? error.message : "unexpected error"}\n`);
    process.exitCode = 2;
  }
);
