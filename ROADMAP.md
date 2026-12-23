# Roadmap

Planned work, in rough order. None of it is funded or dated. An item is here because it removes a limit the specification states today.

## What exists

- The format specification for versions 1.1 and 1.2, with 42 test vectors.
- A reference verifier in TypeScript.

## Limits today

- The ConsentOS service does not yet export ledger records and chain rows. The export bundle is a draft.
- There is one implementation. The text has not been proven by a second.
- No external security review has been done.
- Anchor public keys are not published, so anchors cannot be checked by a third party.
- The operator that holds the signing keys also serves the public keys.

## Planned

1. **Export bundle made normative.** Appendix A becomes a full section, with a JSON Schema and bundle-level vectors.
2. **A second implementation in another language**, written from the specification alone and passing every vector. Each ambiguity it finds is fixed in the text.
3. **A verifier that runs in the browser.** A static page that checks a file on the user's own device. Nothing is uploaded.
4. **Key trust that does not rest on the operator alone.** A specified way to pin keys and to detect a replaced key, and an anchor section a third party can check.
5. **A mapping to existing consent record standards**, including ISO/IEC TS 27560:2023 and the W3C Data Privacy Vocabulary, with the gaps stated.
6. **An external security review**, with the findings and fixes published.
7. **A guide for implementers** who have never used ConsentOS.

## Not planned here

- The signing service, key custody and the rest of the ConsentOS service. They are not open source.
- The 1.0 keyed-hash format. A third party cannot check it.
- Parental consent evidence records. They may be added as a later format version.

Exporting ledger records from the ConsentOS service is the operator's own work. It is not part of this repository.
