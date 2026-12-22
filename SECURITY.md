# Security policy

## Scope

In scope: this repository. That is the format specification, the test vectors and the verifier code.

Out of scope: the ConsentOS service itself, including `app.consentos.in` and `consentos.in`. Do not test against the live service or against any organisation's data.

Of most interest:

- an input the verifier reports as verified that it should not;
- two inputs with different meaning and the same canonical bytes;
- a signature this verifier accepts and another strict Ed25519 verifier refuses, or the reverse;
- a difference between the specification text and what the verifier does;
- an input that makes the verifier throw, hang or use unbounded memory.

## Reporting

Report privately through GitHub: open the **Security** tab of this repository, [github.com/CivicLayer/ledger-format](https://github.com/CivicLayer/ledger-format/security), and choose **Report a vulnerability**. The report is visible only to the maintainers.

Please do not open a public issue for a suspected vulnerability.

Include the input that shows the problem, the verifier version and what you expected. Use synthetic data only. Never send real consent records or personal data.

## What to expect

A report is acknowledged within 7 days. A confirmed problem is fixed in a new release and described in a GitHub security advisory on this repository.

This project is maintained by a small team. There is no bug bounty.

## Supported versions

Every published format version stays verifiable. Security fixes are made to the latest verifier release only.
