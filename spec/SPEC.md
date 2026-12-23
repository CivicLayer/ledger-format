# ConsentOS Ledger Format

Status: public draft, open for review. Format versions covered: 1.1 and 1.2.
Known limits are stated where they apply: sections 1, 4.2, 8 and 9, and Appendix A.
Test vectors: `vectors/ledger-vectors-1.json` (format `consentos-ledger-vectors-1`).

This document defines the bytes a ConsentOS ledger record is signed over, how records are linked into a per-organisation hash chain, and how a signature is checked. Anyone holding an exported record, its signature and the public key the operator publishes for the organisation can repeat the check with this document.

The key words MUST, MUST NOT and MAY are used as in RFC 2119.

## 1. What verification establishes

A successful verification establishes three things:

1. The record's fields are the ones that were signed. Any change to a signed field changes the bytes and the signature fails.
2. The signature was made with the private key that matches the public key the operator publishes under the record's `key_id`. The operator serves that key (section 9.3). Verification shows a match with the published key, not that the key belongs to anyone else.
3. For chain rows, each row commits to the row before it, so a row cannot be removed from or inserted into the middle of an exported chain without the break being visible.

It does not establish the following, and no claim built on this format may say otherwise:

- That the signing key was not compromised. Signing keys are generated and held by CivicLayer Technologies Private Limited, the operator of ConsentOS, one key per organisation. They are not held by the organisation and cannot be exported.
- That the published key was not replaced. A verifier that fetches the key on each run trusts the endpoint on each run.
- That the operator did not sign a second, different history. A verifier that sees one export cannot rule out another. Anchors (section 8) narrow this once anchor keys are published; they do not remove it.
- That an export is complete. A chain can be checked from its first row to the last row supplied. Rows after the last one supplied are not covered.
- That the facts in a record are true. A record states what was captured. An imported record carries times asserted by the organisation that imported it.
- That any legal requirement is met.

Records in the earlier 1.0 format are authenticated with a keyed hash under a secret shared between the operator and the organisation. They cannot be checked without that secret and are outside this document.

## 2. Canonical bytes

Every signed object has one canonical byte string:

```
canonical = UTF-8( prefix + JSON(fields) )
```

- `prefix` is a version line ending in a single line feed (U+000A). Section 3 lists the prefixes.
- `fields` is an ordered list of strings. Every field is a string, including numbers, booleans and absent values.
- `JSON(fields)` is a JSON array of those strings with no whitespace between tokens, serialised as ECMAScript `JSON.stringify` serialises an array of strings: `"` and `\` are escaped with a backslash; U+0008, U+0009, U+000A, U+000C and U+000D are written `\b`, `\t`, `\n`, `\f`, `\r`; other code points below U+0020 are written `\u00XX` in lowercase hex; every other character, including non-ASCII text, is written as itself.

The first field names the kind of object. Two objects of different kinds therefore never share bytes.

A field value MUST NOT contain U+0000 and MUST be well-formed Unicode (no unpaired surrogate). An implementation MUST refuse such a value. It MUST NOT strip or replace it.

Parsing the JSON array of a canonical and serialising it again MUST give the same bytes. A verifier that receives canonical bytes rather than fields SHOULD apply that check before trusting them.

## 3. Prefixes

| Prefix (followed by U+000A) | Used for |
|---|---|
| `consentos-ledger-1.1` | 1.1 records, every chain row, every anchor |
| `consentos-ledger-1.2` | 1.2 records |
| `consentos-language-evidence-1.2` | the language evidence hashed into 1.2 records |

Chain rows and anchors keep the 1.1 prefix in every format version. They cover record hashes, so they do not change when a record format does.

## 4. Field shapes

| Shape | Rule |
|---|---|
| UUID | `^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`. Lowercase only. |
| Hash | `^[0-9a-f]{64}$`. Lowercase hex SHA-256. |
| Key id | `^k1_[0-9a-f]{32}$` for an organisation key. `^a1_[0-9a-f]{32}$` for an anchor key. |
| Free text | Any non-empty string that meets section 2. |
| Timestamp | See 4.1. |
| Date | `YYYY-MM-DD`, a real calendar date, years 0001 to 9999. |
| Count | A non-negative integer no greater than 2^53 - 1, in decimal with no leading zero. |

An implementation MUST refuse a value that does not match its shape. It MUST NOT repair it, for example by lowercasing a UUID.

### 4.1 Timestamps in records, chain rows and anchors

Input is accepted only in the form `YYYY-MM-DDTHH:MM:SS[.f]{Z|+HH:MM|-HH:MM}` where the fraction has one to six digits, the date is a real calendar date, and the instant falls in years 0001 to 9999 both before and after the offset is applied. A timestamp without `Z` or an offset MUST be refused.

The field value is that instant in UTC with exactly three fractional digits and a `Z`: `YYYY-MM-DDTHH:MM:SS.mmmZ`. Digits beyond the third are truncated, not rounded. `2026-10-05T15:00:00.123999+05:30` becomes `2026-10-05T09:30:00.123Z`.

### 4.2 Timestamps inside language evidence

Timestamps inside the language evidence object (section 7) are different. They are checked against the pattern `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?(Z|[+-][0-9]{2}:[0-9]{2})$` and then signed exactly as written. They are not normalised. `2026-10-16T15:00:00+00:00` and `2026-10-16T15:00:00Z` are different evidence.

Known limit: this is a pattern check only. Unlike 4.1 it does not test that the date exists or that the hour, minute and second are in range, so `2026-13-45T99:99:99Z` passes. The signer and the service's database apply the same pattern, so this is the rule for format 1.2 and a verifier MUST NOT apply a stricter one. A stricter rule would be a new format version (section 12).

## 5. Records, format 1.1

Fields are listed in order. "or `""`" means the empty string is written when the value is absent.

### 5.1 Grant artifact

| # | Field | Shape |
|---|---|---|
| 1 | `"artifact"` | constant |
| 2 | artifact_id | UUID |
| 3 | org_id | UUID |
| 4 | principal_email | Free text |
| 5 | purpose_code | Free text |
| 6 | mechanism | Free text |
| 7 | granted_at | Timestamp |
| 8 | expires_at | Timestamp or `""` |
| 9 | `"1.1"` | constant |
| 10 | notice_version_id | UUID, or `""` when unbound |
| 11 | notice_sha256 | Hash, or `"unbound"` when unbound |
| 12 | key_id | Key id |

Fields 10 and 11 are both set or both unbound. One without the other MUST be refused.

### 5.2 Event

| # | Field | Shape |
|---|---|---|
| 1 | `"event"` | constant |
| 2 | event_id | UUID |
| 3 | artifact_id | UUID |
| 4 | org_id | UUID |
| 5 | event_type | Free text |
| 6 | actor | Free text |
| 7 | mechanism | Free text |
| 8 | created_at | Timestamp |
| 9 | key_id | Key id |

### 5.3 Withdrawal

| # | Field | Shape |
|---|---|---|
| 1 | `"withdrawal"` | constant |
| 2 | event_id | UUID |
| 3 | artifact_id | UUID |
| 4 | org_id | UUID |
| 5 | actor | `data_fiduciary` or `data_principal` |
| 6 | mechanism | `withdrawal_form` |
| 7 | requested_at | Timestamp |
| 8 | created_at | Timestamp |
| 9 | key_id | Key id |

`requested_at` MUST NOT be after `created_at`, compared after normalisation. Any other actor or mechanism MUST be refused: a withdrawal by a person whose identity check did not pass is never signed.

### 5.4 Import

A consent captured elsewhere and brought into the ledger. The asserted times are the importing organisation's claim. `signed_at` is when the ledger received the record.

| # | Field | Shape |
|---|---|---|
| 1 | `"import"` | constant |
| 2 | artifact_id | UUID |
| 3 | org_id | UUID |
| 4 | principal_email | Free text |
| 5 | purpose_code | Free text |
| 6 | asserted_granted_at | Timestamp |
| 7 | asserted_withdrawn_at | Timestamp or `""` |
| 8 | expires_at | Timestamp or `""` |
| 9 | `"1.1"` | constant |
| 10 | key_id | Key id |
| 11 | signed_at | Timestamp |

Rules, compared after normalisation: `asserted_granted_at` is before `signed_at`; `asserted_withdrawn_at`, if set, is not before `asserted_granted_at` and is before `signed_at`; `expires_at`, if set, is after `asserted_granted_at`.

## 6. Records, format 1.2

Format 1.2 binds a grant to the notice the person was shown, in the language they were shown it. The grant event signs the hash of the language evidence. The artifact signs that hash and the id of its grant event, so neither can be exchanged for another.

### 6.1 Grant artifact

| # | Field | Shape |
|---|---|---|
| 1 | `"artifact"` | constant |
| 2 | artifact_id | UUID |
| 3 | org_id | UUID |
| 4 | principal_email | Free text |
| 5 | purpose_code | Free text |
| 6 | mechanism | `explicit_form` or `api_call` |
| 7 | granted_at | Timestamp |
| 8 | expires_at | Timestamp or `""` |
| 9 | `"1.2"` | constant |
| 10 | notice_version_id | UUID |
| 11 | notice_sha256 | Hash |
| 12 | grant_event_id | UUID |
| 13 | language_evidence_sha256 | Hash |
| 14 | key_id | Key id |

### 6.2 Grant event

| # | Field | Shape |
|---|---|---|
| 1 | `"event"` | constant |
| 2 | event_id | UUID |
| 3 | artifact_id | UUID |
| 4 | org_id | UUID |
| 5 | `"granted"` | constant |
| 6 | `"data_fiduciary"` | constant |
| 7 | mechanism | `explicit_form` or `api_call` |
| 8 | created_at | Timestamp |
| 9 | language_evidence_sha256 | Hash |
| 10 | key_id | Key id |

### 6.3 Withdrawal

| # | Field | Shape |
|---|---|---|
| 1 | `"withdrawal"` | constant |
| 2 | event_id | UUID |
| 3 | artifact_id | UUID |
| 4 | org_id | UUID |
| 5 | actor | `data_fiduciary` or `data_principal` |
| 6 | `"withdrawal_form"` | constant |
| 7 | requested_at | Timestamp |
| 8 | created_at | Timestamp |
| 9 | original_grant_event_id | UUID |
| 10 | language_evidence_sha256 | Hash |
| 11 | key_id | Key id |

`requested_at` MUST NOT be after `created_at`.

## 7. Language evidence, format 1.2

The evidence is a JSON object with exactly the 28 keys below and no others. Its canonical bytes are the prefix `consentos-language-evidence-1.2`, a line feed, and a JSON array of 29 strings: the constant `"language-evidence"`, then the 28 values in this order.

| # | Key | Value in the object | Field string |
|---|---|---|---|
| 1 | language | language tag | as is |
| 2 | elected_language | language tag | as is |
| 3 | notice_version_id | UUID | as is |
| 4 | notice_version | integer 1 to 999999999 | decimal |
| 5 | notice_revision_id | UUID | as is |
| 6 | notice_sha256 | Hash | as is |
| 7 | request_version_id | UUID | as is |
| 8 | request_version | integer 1 to 999999999 | decimal |
| 9 | request_revision_id | UUID | as is |
| 10 | request_sha256 | Hash | as is |
| 11 | publication_id | UUID | as is |
| 12 | notice_approval_ids | array of 1 to 32 UUIDs | joined with `,` |
| 13 | request_approval_ids | array of 1 to 32 UUIDs | joined with `,` |
| 14 | approver_refs | array of 2 to 64 UUIDs | joined with `,` |
| 15 | approval_times | array of 2 to 64 timestamps (4.2) | joined with `,` |
| 16 | approval_manifest_sha256 | Hash | as is |
| 17 | selection_attempt_id | UUID | as is |
| 18 | availability | `available` or `unavailable` | as is |
| 19 | unavailable_components | array of 0 to 2 of `notice`, `request`, no repeats | joined with `,` |
| 20 | limitation_shown | boolean | `true` or `false` |
| 21 | limitation_message_version | token | as is |
| 22 | limitation_message_sha256 | Hash | as is |
| 23 | alternative_language_explicitly_chosen | boolean | `true` or `false` |
| 24 | presentation_source | `hosted` or `customer_attested` | as is |
| 25 | presentation_receipt_sha256 | Hash | as is |
| 26 | presented_at | timestamp (4.2) | as is |
| 27 | renderer_version | token | as is |
| 28 | ui_copy_version | token | as is |

A language tag matches `^[a-z]{2,3}(-[A-Z][a-z]{3})?$`. A token matches `^[a-zA-Z0-9._-]{1,64}$`. A version number MUST be a JSON number, not a string.

Every value is ASCII with no quote, backslash or comma, so the comma join is unambiguous and JSON escaping never applies.

Consistency rules. With U meaning `availability` is `unavailable`:

- `limitation_shown` equals U.
- `alternative_language_explicitly_chosen` equals U.
- `unavailable_components` is non-empty exactly when U.
- `language` equals `elected_language` exactly when not U.

`language_evidence_sha256` is the lowercase hex SHA-256 of the canonical bytes.

## 8. Chain rows and anchors

### 8.1 Record hash

`record_sha256` is the lowercase hex SHA-256 of a record's canonical bytes.

### 8.2 Chain row

Each organisation has one chain. Rows are numbered from 1 with no gaps.

| # | Field | Shape |
|---|---|---|
| 1 | `"chain"` | constant |
| 2 | org_id | UUID |
| 3 | seq | Count, at least 1 |
| 4 | record_table | one of the names in 8.3 |
| 5 | record_id | UUID |
| 6 | record_sha256 | Hash |
| 7 | prev_chain_sha256 | Hash, or `"genesis"` for row 1 |
| 8 | key_id | Key id |

`chain_sha256` is the lowercase hex SHA-256 of the chain row's canonical bytes. Row n carries the `chain_sha256` of row n - 1 as its `prev_chain_sha256`. Row 1, and only row 1, carries `"genesis"`.

A sequence number above 2^53 - 1 MUST be refused. It MUST NOT be rounded.

### 8.3 Record table names

Field 4 is a format constant that says which kind of record the row covers. In this version:

| Name | Covers |
|---|---|
| `consent_artifacts` | grant artifacts and imports |
| `consent_events` | events and withdrawals |

Four further names are reserved for a parental consent evidence format that is not part of this document: `parental_diligence_attempts`, `parental_diligence_decisions`, `parental_child_grant_links`, `child_purpose_policies`. A verifier built from this document alone MUST report a row with a reserved name as "not checked", and MUST still check that row's place in the chain.

### 8.4 Anchor

An anchor is a dated, signed statement of one organisation's chain head. It is signed with a platform anchor key, not an organisation key, and it is not a chain row.

| # | Field | Shape |
|---|---|---|
| 1 | `"anchor"` | constant |
| 2 | org_id | UUID |
| 3 | anchor_date | Date (UTC) |
| 4 | head_seq | Count; `0` for an empty chain |
| 5 | head_chain_sha256 | Hash, or `""` when head_seq is 0 |
| 6 | head_key_id | Key id, or `""` when head_seq is 0 |
| 7 | org_entries_since_prev | Count |
| 8 | prev_anchor_date | Date, or `""` for the first anchor |
| 9 | prev_anchor_sha256 | Hash, or `"genesis"` for the first anchor |
| 10 | generated_at | Timestamp |
| 11 | anchor_key_id | Anchor key id |

Rules: fields 5 and 6 are empty exactly when `head_seq` is 0; fields 8 and 9 are both set or both in their first-anchor form; `prev_anchor_date` is before `anchor_date`; the UTC date of `generated_at` is `anchor_date`.

Known limit: this section is informative. Platform anchor public keys are not published. An anchor's bytes can be rebuilt from this section, but its signature cannot be checked by a third party. A verifier MUST NOT report an anchor as verified, and the export bundle in Appendix A does not carry anchors.

## 9. Signatures

### 9.1 What is signed

The signature is Ed25519 (RFC 8032, pure, no context) over the canonical bytes themselves, not over their hash. Each record has one signature. Each chain row has its own signature over the chain row's canonical bytes.

A signature is 64 bytes, written as 86 characters of unpadded base64url. A public key is 32 bytes, written as 43 characters of unpadded base64url. Padding, the standard base64 alphabet, whitespace and non-zero unused bits MUST be refused.

### 9.2 Strict verification profile

RFC 8032 lets verifiers disagree on some inputs. Evidence needs one verdict everywhere, so a verifier MUST apply every check below and MUST treat a failure of any one as "signature invalid":

1. The signature decodes to exactly 64 bytes.
2. S, the second half, is less than the group order L.
3. The public key A is a canonical encoding of a point on the curve, is not of small order, and is torsion-free.
4. R, the first half, is a canonical encoding, is not of small order, and is torsion-free.
5. The RFC 8032 verification equation holds.

Requiring R and A to be torsion-free makes cofactored and cofactorless verifiers agree. An honest signer always produces such values.

### 9.3 Finding the key

A record names its key in `key_id`. The public key is served, with no authentication, at:

```
GET https://app.consentos.in/.well-known/consentos-ledger-keys/{key_id}
```

A found key returns a JSON object:

```json
{
  "key_id": "k1_…",
  "org_id": "…",
  "algorithm": "ed25519",
  "public_key": "…",
  "created_at": "…",
  "retired_at": null
}
```

A malformed or unknown `key_id` returns 404. A caller over the rate limit receives 429, and 503 with `Retry-After` means the lookup failed and can be retried. Responses carry `Access-Control-Allow-Origin: *`. The endpoint does not list keys by organisation.

### 9.4 Choosing and accepting a key

A verifier MUST use the key whose `key_id` is the one the record carries. It MUST NOT fall back to the organisation's current key or to any other key. It MUST report the record as unverifiable, with the reason, when:

- the record has no `key_id`, the key is unknown, or more than one key carries that `key_id`;
- the key's `created_at` or `retired_at`, or the record's signing time, is not a valid timestamp with an explicit zone (`retired_at` MUST be present; `null` means the key is current, and a key document without the member is incomplete);
- the key's `org_id` differs from the record's `org_id`;
- `algorithm` is not `ed25519`;
- the public key fails check 3 of 9.2;
- the record's signing time is before the key's `created_at`, or at or after its `retired_at`.

A key is valid from `created_at` inclusive to `retired_at` exclusive. A retired key keeps verifying records signed while it was current. Key times carry microseconds and MUST be compared at that precision, not rounded to milliseconds.

The signing time is `granted_at` for a grant artifact, `created_at` for an event or withdrawal, and `signed_at` for an import.

A chain row is checked with the key its own `key_id` names, at the signing time of the record it covers.

Known limits:

- The operator's own verifier also checks that a chain row was inserted while its key was current, using the row's insertion time. That time is database metadata, not a signed field. An export does not carry it and a third party could not authenticate it, so a verifier of an export does not make this check.
- A public key fetched from the endpoint is only as trustworthy as the endpoint at that moment, and the operator who holds the signing key also serves the public key. A verifier that matters should save the key document when it is first received, keep it where the operator cannot change it, and check later exports against the saved copy.

## 10. Verifying an exported chain

Given rows 1 to n of one organisation's chain, the records they cover, and the signatures:

1. For each record, rebuild the canonical bytes from its fields (sections 5 to 7), check the signature (section 9), and compute `record_sha256`.
2. For each chain row in order, check that `seq` increases by exactly 1 from 1, that `record_sha256` equals the value computed in step 1 for the record it names, and that `prev_chain_sha256` is `"genesis"` for row 1 and the previous row's `chain_sha256` otherwise.
3. Rebuild each chain row's canonical bytes, check its signature, and compute its `chain_sha256`.
4. For a 1.2 grant, check that the artifact's `grant_event_id` names its grant event, that both carry the same `language_evidence_sha256`, and that the hash equals the hash of the evidence supplied (section 7).
5. For a 1.2 withdrawal, check that `original_grant_event_id` names the grant event of the same `artifact_id`, and that the withdrawal's `language_evidence_sha256` equals that grant event's. When the grant event is not supplied, report the check as not made.
6. Check that every record supplied is named by exactly one chain row. Two rows that name the same record are a failure. A record that no row names is reported as not checked, never as verified.

Report each failure separately and continue. A verifier MUST NOT stop at the first failure, and MUST NOT report a chain as checked when any row was skipped.

## 11. Test vectors

`vectors/ledger-vectors-1.json` holds, for every kind in this document, inputs a conforming implementation MUST accept with their exact canonical bytes and SHA-256, and inputs it MUST refuse with the reason. All data in the vectors is synthetic.

An implementation conforms to this document when it produces the listed bytes for every accepted input and refuses every refused input.

## 12. Versioning

- A change to any field list, field order, shape or prefix is a new format version with a new prefix. Existing prefixes never change meaning.
- Records already signed stay verifiable. A verifier keeps support for every published format version.
- The format version and the version of any verifier software are separate numbers.

## 13. Not in this document

- The 1.0 keyed-hash format.
- Parental consent evidence records and grants that depend on them.
- The evidence pack bundle format.
- How keys are generated, stored or rotated by the operator.

## Appendix A. Export bundle, `consentos-ledger-export-1` (draft)

Known limit: this bundle is defined here so that a verifier has a fixed input. The ConsentOS service does not produce it yet. Until it does, the only signed artefact a customer can take out of the service is the evidence pack bundle, and this appendix describes a format with no production source. It may change before the service produces it.

A bundle is one JSON object for one organisation:

| Member | Holds |
|---|---|
| `format` | `consentos-ledger-export-1` |
| `org_id` | UUID of the organisation |
| `keys` | array of key documents as section 9.3 returns them |
| `records` | array of records |
| `chain` | array of chain rows, in sequence order from row 1 |

A record is an object with:

| Member | Holds |
|---|---|
| `kind` | `artifact-1.1`, `event-1.1`, `withdrawal-1.1`, `import-1.1`, `artifact-1.2`, `event-1.2` or `withdrawal-1.2` |
| `fields` | an object holding the record's fields by the names in sections 5 and 6; absent values are `null`, constants are omitted |
| `ed25519_sig` | the signature over the record's canonical bytes (section 9.1) |
| `language_evidence` | optional, on an `event-1.2` record: the evidence object of section 7 |

A chain row is an object with `seq` (a JSON number), `record_table`, `record_id`, `record_sha256`, `prev_chain_sha256` (`null` for row 1), `key_id` and `ed25519_sig`.

A verifier MUST report three outcomes separately: checks that passed, checks that failed, and checks it could not make (a record not supplied, a reserved record kind, evidence not supplied). It MUST NOT report a bundle as verified when any check failed or could not be made.

Keys inside a bundle come from whoever produced the bundle. A verifier SHOULD let its user supply keys obtained separately and use those in place of the bundle's own.
