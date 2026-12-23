# Contributing

This repository holds a format specification, its test vectors and a reference verifier. The three must always agree. Most of the rules below exist to keep them in step.

## Reporting a problem

- A suspected security problem goes through the private route in [SECURITY.md](SECURITY.md), not a public issue.
- Anything else: open an issue. Say which input shows the problem, what the verifier reported and what you expected. Use synthetic data only. Never post a real consent record or any personal data.

The most useful reports are disagreements: the specification says one thing and the verifier does another, or your own implementation built from the text produces different bytes from the vectors.

## Building and testing

Requires Node.js 20 or later.

```bash
npm ci
npm run typecheck
npm run build
npm test
```

Every pull request runs the same steps on Node.js 20 and 22.

## Changing the verifier

- A fix comes with a test that fails without it.
- `verifyLedgerExport` and `verifyEvidencePack` never throw on bad input and never put a field value in a result. Keep both properties.
- A check that cannot be made is reported as not checked. It is never counted as a pass.
- No new runtime dependency without a reason stated in the pull request.

## Changing the format

The signed bytes of formats 1.1 and 1.2 are fixed. Records already signed must stay verifiable.

- A change to any field list, field order, shape or prefix is a new format version with a new prefix. It is not a patch to an existing one.
- A change to the specification text that does not change the bytes (a clarification, a stated limit) is welcome as a pull request. Say which section and why the current wording misleads.
- A new or changed rule needs vectors: at least one input that must be accepted, with its exact bytes, and one that must be refused, with the reason.

## A second implementation

An independent verifier in another language, written from the specification alone, is the contribution this project most needs. If you write one, the list of places where the text was unclear is as valuable as the code. Open an issue with it.

## Licence of contributions

Code, schema and test vectors are under the Apache License 2.0. Specification text is under Creative Commons Attribution 4.0 International. A contribution is accepted under the licence of the part it changes. There is no separate contributor agreement.
