# Changelog

All notable changes to this crate are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-08-18

First stable release. Implements **DNS Lookup Pro SDK Specification v1**.

### Added

- `Client::lookup` for one or more record types in a single call, plus `all` for
  every forward type at once.
- Ten record types — A, AAAA, CNAME, MX, TXT, NS, SOA, SRV, CAA, PTR — parsed
  from the wire into a `Record` enum, each with a canonical single-line `value()`.
- Shortcut methods: `a`, `aaaa`, `cname`, `mx`, `txt`, `ns`, `soa`, `srv`, `caa`
  and `nameservers`.
- Reverse lookup (`reverse`) for IPv4 and IPv6 in any textual form.
- Email DNS helpers: `spf`, `dmarc` and `dkim`, each returning `Ok(None)` when
  the record is absent.
- Existence checks: `exists` (true for NODATA) and `has`.
- `propagation` — the same query against five public resolvers concurrently,
  with order-insensitive comparison and failed resolvers excluded from the vote.
- Resolver configuration by preset (`cloudflare`, `google`, `quad9`, `opendns`,
  `adguard`), by address, or `system`; default `1.1.1.1`.
- Builder configuration for timeout and retries, returning a configured copy.
- Pluggable `Transport` trait for testing without network access.
- `DnsError` with a stable `ErrorCode` taxonomy; an empty answer is not an error.
- JSON serialization of responses via `to_json()`.
- Vendored specification and 237 conformance vectors under `spec/`, asserted by
  the crate's own test suite.

[1.0.0]: https://github.com/dns-lookup-pro/dnslookup-rust/releases/tag/v1.0.0
