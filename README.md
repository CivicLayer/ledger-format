# ConsentOS ledger verifier

A reference verifier for the ConsentOS ledger format. It rebuilds the exact bytes a consent record was signed over, checks the Ed25519 signature under a strict profile, and walks an organisation's hash chain. The format is defined in [spec/SPEC.md](spec/SPEC.md). Test vectors are in [spec/vectors](spec/vectors).

ConsentOS is consent record infrastructure built for India's Digital Personal Data Protection Act, 2023. It is operated by CivicLayer Technologies Private Limited.

## Status

Public draft, version 0.1.0, open for review. No external security review has been done.

**The ConsentOS service does not yet export ledger records and chain rows.** No customer can download one today. The export format this tool reads, `consentos-ledger-export-1`, is defined in the spec appendix and exercised only by the test vectors and synthetic samples. The one signed artefact a customer can take out of the service now is the evidence pack bundle. This tool checks that too. The ledger export is planned work.

## What a pass means, and what it does not

A pass means:

- every record's fields are the ones that were signed;
- every signature matches the public key supplied for the record's `key_id`;
- every chain row commits to the row before it, from row 1 to the last row supplied.

A pass does not mean:

- **That the signing key was safe.** Signing keys are generated and held by the operator, one per organisation. The organisation does not hold them.
- **That the key is the right key.** The verifier checks against the keys you give it. See "Where keys come from".
- **That no other history exists.** One export cannot rule out a second, different one.
- **That the export is complete.** Rows after the last one supplied are not covered.
- **That the facts in a record are true**, or that any legal requirement is met.

Records in the older 1.0 format use a shared-secret keyed hash. This tool cannot check them and does not try.

## Use

Requires Node.js 20 or later.

The package is not on npm. Build it from a checkout:

```bash
npm ci
npm run build
node dist/cli.js export.json --key key.json
node dist/cli.js pack-bundle.json --key key.json
```

You must say where the keys come from. There is no default, because the answer decides what a pass is worth.

One line is printed per check: `PASS`, `FAIL` or `SKIP`. The exit code is 0 only when every check passed and none was skipped. A skipped check is never counted as verified. On a pass the tool prints the organisation id the file was verified for. Check that it is the organisation you expect.

The tool reads two kinds of file:

| `format` | What it is |
|---|---|
| `consentos-ledger-export-1` | Records, chain rows and keys for one organisation. Draft format, defined in the spec appendix. |
| `consentos-evidence-pack-1` | The JSON bundle of an evidence pack: one signed manifest. |

## Where keys come from

| Option | Keys used | What a pass shows |
|---|---|---|
| `--key key.json` (repeatable) | Key documents you saved earlier | The file matches keys you already hold. The strongest of the three. |
| `--fetch-keys` | Fetched from the operator's key endpoint | The file matches what the endpoint serves now. This trusts the endpoint for the run: the operator who holds the signing key also serves the public key. |
| `--trust-embedded-keys` | The keys inside the export file | The file is self-consistent. It does not show who produced it: anyone can build a file that passes this way. |

Whichever option you choose, those keys replace any keys inside the file. For anything that matters, save the key document when you first receive it, keep it somewhere the operator cannot change, and use `--key` from then on.

## As a library

```ts
import { verifyLedgerExport, artifactCanonical, verifyEd25519Strict } from "consentos-ledger-verifier";

const verdict = await verifyLedgerExport(exportDocument);
if (!verdict.verified) console.log(verdict.results.filter((r) => r.status !== "pass"));
```

`verifyLedgerExport` and `verifyEvidencePack` never throw on bad input and never include a field value in a result, because a value can be personal data.

## Conformance

An implementation in any language conforms to the format when it produces the listed bytes for every accepted input in the vectors file and refuses every refused input. `npm test` runs this verifier against them.

## Contributing and roadmap

See [CONTRIBUTING.md](CONTRIBUTING.md) and [ROADMAP.md](ROADMAP.md). An independent implementation in another language is the contribution this project most needs.

## Licence

Code, JSON Schema and test vectors: Apache License 2.0 ([LICENSE](LICENSE)). Specification text: Creative Commons Attribution 4.0 International ([spec/LICENSE](spec/LICENSE)).

"ConsentOS" and "CivicLayer" are trademarks of CivicLayer Technologies Private Limited. The licences above grant no right to use them. Producing or checking records in this format does not make a product certified, endorsed or approved by CivicLayer.
