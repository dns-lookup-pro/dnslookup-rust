# DNS Lookup Pro SDK — Specification

[`SPEC.md`](SPEC.md) is the normative contract. `vectors/` is its
machine-readable half: 234 offline conformance cases that every implementation
asserts against.

## Using it in an implementation

Copy `SPEC.md` and `vectors/` into the package (`spec/` at the package root)
and write one test that walks every case. Do not fork the vectors — if a case
looks wrong, fix it here and re-vendor everywhere.

| File               | Covers                                                     |
| ------------------ | ---------------------------------------------------------- |
| `domains.json`     | domain normalization and validation (§2.1)                 |
| `ip.json`          | IP parsing, RFC 5952 text, ARPA names (§2.2, §3.5)         |
| `wire.json`        | packet decoding — hex response → normalized records (§5) |
| `values.json`      | `value` presentation strings (§5)                          |
| `helpers.json`     | SPF / DMARC / DKIM parsing (§3.7–3.9)                     |
| `propagation.json` | consistency and `expected` computation (§3.14)             |
| `resolvers.json`   | resolver string parsing (§3.13)                            |
| `errors.json`      | failure taxonomy (§6)                                      |

Everything is offline. `wire.json` carries hex-encoded DNS response packets, so
decoding is tested without a network; tests that need live DNS must be tagged
so CI can skip them.

## Regenerating

`wire.json` and `ip.json` are generated — edit the generator, not the JSON:

```sh
node tools/build-wire-vectors.mjs
node tools/build-ip-vectors.mjs
node tools/validate-vectors.mjs
```

`validate-vectors.mjs` checks that every file parses, declares `version: 1`,
and has unique case ids. Run it after any edit.

## Case ids are stable

A case id is never re-purposed. Add or remove cases; do not change what an
existing id means, or vendored copies across nine repositories will disagree
about what they are asserting.
