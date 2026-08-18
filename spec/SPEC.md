# DNS Lookup Pro SDK Specification — v1

Status: **stable for v1.x**
Last updated: 2026-08-17

This document is the single normative contract for every DNS Lookup Pro SDK
implementation (PHP, Laravel, JavaScript/TypeScript, Python, Go, Java, .NET,
Rust, Ruby, …).

Every implementation MUST:

1. Expose the public API described in §3 using that language's idioms.
2. Produce the normalized data described in §4 and §5.
3. Map failures to the error taxonomy in §6.
4. Vendor `spec/vectors/` and assert against it in its own test suite (§9).

Where this document says MUST / MUST NOT / SHOULD / MAY, the words carry their
RFC 2119 meaning.

---

## 1. Scope

v1 is a **DNS lookup SDK**. It performs its own DNS queries over the wire
(UDP with TCP fallback) rather than wrapping each platform's native resolver
API. This is deliberate: native APIs disagree about TTL exposure, record
ordering, custom-resolver support, IPv6, and error reporting, and they cannot
implement §3.14 (propagation) at all.

In scope for v1:

- Record types: `A`, `AAAA`, `CNAME`, `MX`, `TXT`, `NS`, `SOA`, `SRV`, `CAA`, `PTR`
- Forward lookup, multi-type lookup, `all()`
- Reverse lookup (IPv4 + IPv6)
- Custom resolver, timeout, retries
- Email/DNS helpers: SPF, DMARC, DKIM
- Existence checks
- Propagation check across public resolvers

Explicitly **out of scope for v1** (candidates for 1.1+):

- DNSSEC validation, `DS`/`DNSKEY`/`RRSIG` records
- DNS-over-HTTPS / DNS-over-TLS transports
- Zone transfers (`AXFR`), dynamic updates
- Caching layers (a Laravel-side cache decorator is allowed, see §11)
- `diagnose()` — reserved, see §12

---

## 2. Terminology and normalization

### 2.1 Domain names

Input domain names MUST be normalized before use:

1. Trim surrounding ASCII whitespace — space, `\t`, `\n`, `\r`, `\v`, `\f` and
   nothing else. Several runtimes include `NUL` in their default trim set,
   which would silently turn `"example.com\0"` into a valid name.
2. Strip a single trailing `.` if present.
3. If the name contains non-ASCII characters, convert to A-label form
   (punycode / IDNA 2008, `xn--…`). If the runtime cannot perform IDNA
   conversion, it MUST raise `InvalidDomain` rather than sending UTF-8 bytes.
4. Lowercase the ASCII result.

The normalized name MUST be validated:

- total length 1–253 characters
- at least one label
- each label 1–63 characters
- each label matches `^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?$`
  (`_` is allowed because `_dmarc`, `_domainkey`, and `SRV` names require it)
- the last label MUST NOT be fully numeric (that would be an IP address)

A name failing validation MUST raise `InvalidDomain` (§6) **before** any
network I/O.

`query.name` in the response is the normalized name.

### 2.2 IP addresses

IPv4 and IPv6 literals are accepted for `reverse()`. IPv6 input MUST be
accepted in any RFC 4291 textual form, including compressed (`::1`) and
IPv4-mapped (`::ffff:1.2.3.4`) forms. Invalid input raises `InvalidIpAddress`.

### 2.3 Record type names

Record types are case-insensitive on input and MUST be uppercased in output.
An unrecognized type raises `UnsupportedRecordType` before network I/O.

Numeric type codes:

| Type    | Code |
| ------- | ---- |
| `A`     | 1    |
| `NS`    | 2    |
| `CNAME` | 5    |
| `SOA`   | 6    |
| `PTR`   | 12   |
| `MX`    | 15   |
| `TXT`   | 16   |
| `AAAA`  | 28   |
| `SRV`   | 33   |
| `CAA`   | 257  |

Class is always `IN` (1).

### 2.4 Target/host values

Any domain-valued field inside a record (`target`, `mname`, `rname`) MUST be
normalized the same way as §2.1: trailing dot stripped, lowercased. The DNS
root (`.`) is represented as the empty string `""`.

---

## 3. Public API

Method names are given in `lowerCamelCase`. Implementations MUST use the
casing idiomatic for their language (`snake_case` in Python/Ruby/Rust,
`PascalCase` in Go/.NET exports) but MUST NOT rename the concept.

### 3.1 Client construction

A client MUST be constructible with no arguments and sensible defaults (§7).
Configuration MUST be available both at construction time and via chainable
setters (§3.15). Setters return a client configured with the new value;
whether that is the same instance mutated or a clone is language-idiomatic,
but MUST be documented.

### 3.2 `lookup(domain, type = "A")` → `Response`

`type` accepts:

- a single type name — `lookup("example.com", "MX")`
- a list of type names — `lookup("example.com", ["A", "AAAA", "MX"])`
- omitted → defaults to `"A"`

For a list, the implementation performs one query per type (concurrently where
the language permits) and merges the answers into one `Response` (§4.4).

### 3.3 `all(domain)` → `Response`

Equivalent to `lookup(domain, ["A","AAAA","CNAME","MX","TXT","NS","SOA","SRV","CAA"])`.

`PTR` is **not** included — it is meaningless for a forward name.

### 3.4 Per-type shortcuts

`a`, `aaaa`, `cname`, `mx`, `txt`, `ns`, `soa`, `srv`, `caa`

Each takes a domain and returns a **list of records of that type** (not a
`Response`). They are conveniences over `lookup()`; error behavior is
identical.

`mx(domain)` MUST return records sorted ascending by `priority`, then
ascending by `target` for equal priorities.

`ns(domain)` returns records; `nameservers(domain)` returns a plain list of
target strings, sorted ascending.

`srv(domain)` MUST return records sorted by `priority` ascending, then
`weight` **descending**, then `target` ascending.

### 3.5 `reverse(ip)` → `ReverseResult`

Builds the `in-addr.arpa` / `ip6.arpa` name, queries `PTR`, and returns:

```json
{ "ip": "8.8.8.8", "hostname": "dns.google", "hostnames": ["dns.google"], "ttl": 86400 }
```

- `hostnames` — all PTR targets, normalized and sorted ascending
- `hostname` — `hostnames[0]`, or `null` when there are none
- `ttl` — the smallest TTL among the PTR records, or `null` when there are none

A reverse lookup with no PTR record MUST NOT throw: it returns
`hostname = null` and an empty `hostnames`. `NXDOMAIN` on the ARPA name is
also reported this way (an unmapped address is a normal answer, not an error).

### 3.6 `txt(domain)`

Returns `TXT` records. See §5.7 for chunk handling.

### 3.7 `spf(domain)` → `SpfResult | null`

Selects TXT records whose `value` begins with `v=spf1` (case-insensitive
comparison of the `v=spf1` prefix only).

```json
{ "record": "v=spf1 include:_spf.google.com ~all", "mechanisms": ["include:_spf.google.com", "~all"], "all": "~all" }
```

- `mechanisms` — the record split on runs of ASCII whitespace, with the
  leading `v=spf1` term removed, in document order
- `all` — the last term matching `^[-+~?]?all$`, or `null`
- returns `null` when no SPF record exists
- when more than one SPF record exists the domain is misconfigured; the
  implementation MUST return the first in wire order and expose the count via
  `SpfResult.count`

### 3.8 `dmarc(domain)` → `DmarcResult | null`

Queries `TXT` at `_dmarc.<domain>` and selects records starting with `v=DMARC1`.

```json
{ "record": "v=DMARC1; p=reject; rua=mailto:a@b.c", "tags": { "v": "DMARC1", "p": "reject", "rua": "mailto:a@b.c" }, "policy": "reject" }
```

- `tags` — the record split on `;`, each term split on the first `=`, keys and
  values trimmed; keys lowercased, values kept verbatim
- `policy` — the `p` tag, or `null`
- returns `null` when no DMARC record exists (including `NXDOMAIN` on
  `_dmarc.<domain>`, which MUST NOT throw)

### 3.9 `dkim(domain, selector)` → `DkimResult | null`

Queries `TXT` at `<selector>._domainkey.<domain>` and selects records
containing a `p=` tag (`v=DKIM1` is common but optional in the wild).

```json
{ "selector": "default", "record": "v=DKIM1; k=rsa; p=MIGf...", "tags": { "v": "DKIM1", "k": "rsa", "p": "MIGf..." } }
```

Tag parsing is identical to §3.8. Returns `null` when absent; `NXDOMAIN` on
the selector name MUST NOT throw.

### 3.10 `nameservers(domain)` → `string[]`

See §3.4.

### 3.11 `exists(domain)` → `bool`

`true` when the name resolves to anything at all. Implemented as: query `A`;
if the status is `NOERROR` return `true` (even with zero records — NODATA
means the name exists); if `NXDOMAIN` return `false`. Transport-level errors
(`Timeout`, `ResolverFailure`, `ServFail`) MUST still propagate — a broken
resolver is not evidence of absence.

### 3.12 `has(domain, type)` → `bool`

`true` when at least one record of `type` exists. `NXDOMAIN` returns `false`
rather than throwing. Transport errors propagate, as in §3.11.

### 3.13 `resolvers` presets

Implementations MUST accept these case-insensitive preset names wherever a
resolver is accepted, in addition to raw IP literals and `ip:port`:

| Preset       | IPv4                 | IPv6                   |
| ------------ | -------------------- | ---------------------- |
| `cloudflare` | `1.1.1.1`            | `2606:4700:4700::1111` |
| `google`     | `8.8.8.8`            | `2001:4860:4860::8888` |
| `quad9`      | `9.9.9.9`            | `2620:fe::fe`          |
| `opendns`    | `208.67.222.222`     | `2620:119:35::35`      |
| `adguard`    | `94.140.14.14`       | `2a10:50c0::ad1:ff`    |
| `system`     | OS-configured (§7.2) |                        |

Default port is `53`; `ip:port` overrides it. IPv6 literals with a port MUST
use bracket form `[2606:4700:4700::1111]:53`.

### 3.14 `propagation(domain, type = "A")` → `PropagationResult`

Queries the five public presets above (`cloudflare`, `google`, `quad9`,
`opendns`, `adguard`) **concurrently where the language permits**, using the
IPv4 address of each.

```json
{
  "query": { "name": "example.com", "type": "A", "types": ["A"] },
  "consistent": true,
  "expected": ["93.184.216.34"],
  "resolvers": [
    { "resolver": "cloudflare", "address": "1.1.1.1", "status": "NOERROR",
      "answer": ["93.184.216.34"], "duration_ms": 21, "error": null }
  ]
}
```

Rules:

- `answer` is the list of record `value` strings (§5.1), **sorted ascending**,
  so ordering differences between resolvers do not count as inconsistency.
- A resolver that fails contributes `answer: []`, a non-null `error`
  (`{ "code": "Timeout", "message": "…" }`), and `status` reflecting what was
  learned (`"TIMEOUT"`, `"SERVFAIL"`, …). **`propagation()` itself MUST NOT
  throw** for per-resolver failures.
- `expected` is the answer set shared by the largest number of **successful**
  resolvers (`error == null`). Ties are broken by choosing the
  lexicographically smallest set when serialized as `"\n"`-joined values, so
  the result is deterministic.
- `consistent` is `true` when every successful resolver reports exactly
  `expected` **and** at least two resolvers succeeded. With fewer than two
  successes, `consistent` is `false`.
- `PropagationResult.agreement` is the count of successful resolvers matching
  `expected`; `PropagationResult.succeeded` is the count of successful
  resolvers.
- `resolvers` MUST be ordered as listed above (cloudflare, google, quad9,
  opendns, adguard), not by completion time.
- `NXDOMAIN` from a resolver is a **successful** observation, not an error:
  `status: "NXDOMAIN"`, `answer: []`, `error: null`. A uniformly nonexistent
  name is therefore `consistent: true` with `expected: []`.

### 3.15 Configuration setters

| Setter             | Meaning                                                                  |
| ------------------ | ------------------------------------------------------------------------ |
| `resolver(value)`  | preset name, IP, or `ip:port` (§3.13)                                    |
| `timeout(seconds)` | per-attempt timeout, seconds; accepts fractional values                  |
| `retries(n)`       | **additional** attempts after the first (so `n = 1` → up to 2 attempts) |

`timeout` MUST reject values `<= 0`; `retries` MUST reject values `< 0`
(raising the language's standard argument error, not a `DnsError`).

---

## 4. Response object

### 4.1 Canonical JSON

```json
{
  "query": { "name": "example.com", "type": "MX", "types": ["MX"] },
  "status": "NOERROR",
  "records": [
    { "type": "MX", "name": "example.com", "ttl": 300,
      "value": "10 mail.example.com", "priority": 10, "target": "mail.example.com" }
  ],
  "resolver": "1.1.1.1",
  "duration_ms": 21
}
```

Every implementation MUST be able to serialize a `Response` to exactly this
shape (`toArray()` / `to_dict()` / `MarshalJSON` / `ToJson` / `Serialize`).
Key order is not significant; key **names** are.

### 4.2 `query`

| Field   | Type     | Notes                                                    |                                                           |
| ------- | -------- | -------------------------------------------------------- | --------------------------------------------------------- |
| `name`  | string   | normalized (§2.1)                                        |                                                           |
| `type`  | string \ | null                                                     | the type when exactly one was requested, otherwise `null` |
| `types` | string[] | always present, always non-empty, in the order requested |                                                           |

Both `type` and `types` are carried: `type` is what callers reach for in the
single-type case (the overwhelming majority), `types` is what statically typed
implementations can rely on unconditionally.

### 4.3 `status`

One of `NOERROR`, `NXDOMAIN`, `SERVFAIL`, `REFUSED`, `FORMERR`, `NOTIMP`,
`TIMEOUT`, `OTHER`. A successful `Response` always carries `NOERROR` — other
statuses reach the caller only through errors (§6) or through
`propagation()` / `has()` / `exists()`, which inspect status without throwing.

### 4.4 Which wire records become `Response.records`

Only the **ANSWER** section is decoded into `records`. The AUTHORITY and
ADDITIONAL sections are ignored in v1 (the `SOA` that accompanies a NODATA
reply is therefore not returned as a record).

Within the ANSWER section, **every** record whose type is in §2.3 is included,
not only records matching the question type. A query for `A` against a name
with a `CNAME` therefore returns both the `CNAME` and the resulting `A`
records, in wire order — the alias chain is real data and hiding it would be
lossy. Records of types outside §2.3 are skipped rather than raising.

The per-type shortcuts (§3.4) filter by type, so `a(domain)` still returns
only `A` records.

### 4.5 Multi-type merge

When several types are requested:

- `records` is the concatenation of each type's answers, in the order the
  types were requested; ordering within a type is preserved from the wire
  (except where §3.4 mandates sorting).
- `duration_ms` is wall-clock for the whole operation, not the sum of queries.
- `status` is `NOERROR` if **any** query returned `NOERROR`.
- If **every** query returned `NXDOMAIN`, the operation raises `NxDomain`.
- If some queries fail at transport level while others succeed, the successful
  answers are returned and the failures are dropped. When **all** queries fail
  at transport level, the first error is raised.

### 4.6 Response helpers

Implementations MUST provide:

- `records` — flat list of all records
- `byType()` — records grouped by type name, e.g. `{ "A": [...], "MX": [...] }`;
  types requested but not present MUST be included with an empty list
- `ofType(type)` — records of one type
- `values()` — the `value` string of every record, in `records` order
- `isEmpty()` — `true` when `records` is empty

The `byType()` grouping is what produces the `{ "records": { "A": [], ... } }`
shape when callers want it; the canonical wire shape (§4.1) stays flat so that
one schema describes every response.

---

## 5. Record objects

### 5.1 Common fields

Every record has:

| Field   | Type   | Notes                                                      |                                                              |
| ------- | ------ | ---------------------------------------------------------- | ------------------------------------------------------------ |
| `type`  | string | uppercase                                                  |                                                              |
| `name`  | string | owner name, normalized (§2.1, §2.4)                        |                                                              |
| `ttl`   | int \  | null                                                       | seconds, as received; `null` only when genuinely unavailable |
| `value` | string | canonical single-line presentation, defined per type below |                                                              |

`value` exists so that comparison, deduplication, propagation diffing, CLI
output, and logging are identical across languages and types. It MUST be
generated from the parsed fields, never copied from raw wire text.

Implementations with a type system SHOULD model each record type as its own
class/struct (`ARecord`, `MxRecord`, …) implementing a common `Record`
interface. Dynamically typed implementations MAY use one record type with
per-type attributes, but MUST still expose exactly the fields below.

### 5.2 `A` / `AAAA`

| Field     | Type   |
| --------- | ------ |
| `address` | string |

- `A` — dotted-quad.
- `AAAA` — RFC 5952 canonical text: lowercase hex, longest run of zero groups
  compressed to `::` (leftmost run on a tie), no leading zeros in a group. A
  single zero group is written `0`, never `::`.
- `value` = `address`

v1 always writes all eight groups as hex, including IPv4-mapped addresses:
`::ffff:1.2.3.4` canonicalizes to `::ffff:102:304`. RFC 5952 §5 permits the
dotted tail, but the platform formatters in nine languages disagree about when
to use it, and a canonical form that varies by runtime is worse than one that
is merely unfamiliar.

### 5.3 `CNAME` / `NS` / `PTR`

| Field    | Type   |
| -------- | ------ |
| `target` | string |

`value` = `target`

### 5.4 `MX`

| Field      | Type   |
| ---------- | ------ |
| `priority` | int    |
| `target`   | string |

`value` = `"{priority} {target}"` — e.g. `"10 mail.example.com"`

A null MX (`target` == root) serializes as `"0 ."` with `target = ""`.

### 5.5 `SOA`

| Field     | Type   |
| --------- | ------ |
| `mname`   | string |
| `rname`   | string |
| `serial`  | int    |
| `refresh` | int    |
| `retry`   | int    |
| `expire`  | int    |
| `minimum` | int    |

`value` = `"{mname} {rname} {serial} {refresh} {retry} {expire} {minimum}"`

`rname` is kept in DNS form (`hostmaster.example.com`), **not** converted to an
email address.

### 5.6 `SRV`

| Field      | Type   |
| ---------- | ------ |
| `priority` | int    |
| `weight`   | int    |
| `port`     | int    |
| `target`   | string |

`value` = `"{priority} {weight} {port} {target}"`

### 5.7 `TXT`

| Field    | Type     |
| -------- | -------- |
| `text`   | string   |
| `chunks` | string[] |

A TXT record is a sequence of length-prefixed character-strings. `chunks`
preserves them individually; `text` is their **concatenation with no
separator** (this is what SPF/DKIM/DMARC semantics require for records that
exceed 255 bytes).

`value` = `text`

Bytes are decoded as UTF-8 where valid; invalid sequences are replaced with
`U+FFFD` rather than raising.

### 5.8 `CAA`

| Field    | Type   |
| -------- | ------ |
| `flags`  | int    |
| `tag`    | string |
| `value_` | string |

The property carrying the CAA value MUST be named so it does not collide with
the common `value` field; implementations name it `caaValue` (PHP/JS/Java/.NET),
`caa_value` (Python/Ruby/Rust), or `CAAValue` (Go). In **JSON** it is
serialized under the key `"caa_value"`.

`value` = `"{flags} {tag} \"{caa_value}\""` — e.g. `0 issue "letsencrypt.org"`
(the inner value is wrapped in double quotes, and any `\` or `"` inside it is
backslash-escaped).

`tag` is lowercased.

---

## 6. Errors

All SDK errors derive from a single base type:

| Language | Base                                  |
| -------- | ------------------------------------- |
| PHP      | `DnsLookupPro\Exception\DnsException` |
| JS/TS    | `DnsError`                            |
| Python   | `DnsError`                            |
| Java     | `DnsException`                        |
| .NET     | `DnsException`                        |
| Ruby     | `DnsLookupPro::Error`                 |
| Rust     | `DnsError` enum                       |
| Go       | `*dns.Error` with `Code`              |

### 6.1 Taxonomy

| Code                    | Raised when                                                              |
| ----------------------- | ------------------------------------------------------------------------ |
| `InvalidDomain`         | domain fails §2.1 validation                                             |
| `InvalidIpAddress`      | `reverse()` argument is not a valid IP                                   |
| `UnsupportedRecordType` | requested type is not in §2.3                                            |
| `NxDomain`              | authoritative answer says the name does not exist (RCODE 3)              |
| `ServFail`              | RCODE 2                                                                  |
| `Timeout`               | no usable reply within `timeout` on every attempt                        |
| `ResolverFailure`       | RCODE 1/4/5/other, malformed reply, ID/question mismatch, socket failure |

Every error MUST carry a machine-readable `code` equal to the identifier above,
a human-readable message, and — where applicable — the queried `name`, `type`,
and `resolver`.

### 6.2 Rules

- An implementation MUST NOT return `false`, `nil`, or an empty result to
  signal a failure covered above. The one exception is §3.5/§3.7–3.9, where
  absence is a legitimate answer.
- **NODATA is not an error.** `NOERROR` with zero answers returns an empty
  `Response`.
- A truncated (`TC=1`) UDP reply MUST trigger a TCP retry; only a failed TCP
  attempt is an error.
- A reply whose transaction ID or question section does not match the query
  MUST be discarded and the attempt retried; if attempts are exhausted this is
  `ResolverFailure`.

---

## 7. Resolver behavior

### 7.1 Transport

1. Send the query over **UDP** to `resolver:port`.
2. If the reply has `TC=1`, re-issue the same query over **TCP** (2-byte
   length prefix, RFC 1035 §4.2.2).
3. On timeout or discarded reply, retry per §3.15 up to `retries` additional
   attempts. Each attempt uses a **fresh transaction ID** and a fresh source
   port.
4. The query sets `RD=1` (recursion desired), `QDCOUNT=1`, one question, no
   additional records. v1 does **not** send EDNS0 — large answers are handled
   by the TCP fallback in step 2.

### 7.2 Default resolver

The default resolver is **`1.1.1.1`**, not the OS resolver.

This is a deliberate deviation from "system DNS by default": identical
defaults across nine languages and every CI environment matter more than
matching host configuration, and propagation/TTL semantics are only
meaningful against a known resolver. Callers who want host configuration ask
for it explicitly with `resolver("system")`.

`resolver("system")` MUST attempt, in order:

1. POSIX: parse `nameserver` lines from `/etc/resolv.conf`.
2. Windows: query the OS for configured DNS servers by whatever mechanism the
   runtime offers (adapter enumeration, `HKLM\SYSTEM\CurrentControlSet\
   Services\Tcpip\Parameters\NameServer`, …).
3. Fall back to `1.1.1.1`.

The `resolver` field in the response MUST report the **address actually used**
(e.g. `"192.168.1.1"`), never the literal string `"system"`.

### 7.3 Timing

`duration_ms` is measured with a monotonic clock, from immediately before the
first attempt is sent to immediately after the last reply is parsed, rounded
to the nearest integer millisecond. It MUST NOT include domain validation or
response construction performed before/after the network phase.

---

## 8. Defaults

| Setting         | Default                                     |
| --------------- | ------------------------------------------- |
| resolver        | `1.1.1.1`                                   |
| port            | `53`                                        |
| timeout         | `5.0` s                                     |
| retries         | `1`                                         |
| record type     | `A`                                         |
| propagation set | cloudflare, google, quad9, opendns, adguard |

Worst-case wall clock for a single-type lookup is therefore
`(retries + 1) × timeout` = 10 s.

---

## 9. Conformance test vectors

`spec/vectors/` is the machine-readable half of this document. Every
implementation MUST vendor a copy and assert against **all** of it. The files:

| File               | Asserts                                                      |
| ------------------ | ------------------------------------------------------------ |
| `domains.json`     | §2.1 normalization and validation                            |
| `ip.json`          | §2.2 parsing and §3.5 ARPA name construction                 |
| `wire.json`        | §5 decoding: hex response packet → normalized records       |
| `values.json`      | §5 `value` presentation strings                              |
| `helpers.json`     | §3.7–3.9 SPF/DMARC/DKIM parsing from TXT input              |
| `propagation.json` | §3.14 consistency/expected computation from resolver answers |
| `resolvers.json`   | §3.13 resolver string parsing                                |
| `errors.json`      | §6 RCODE → error code mapping                               |

The vectors are entirely offline: `wire.json` contains hex-encoded DNS
response packets, so record decoding is tested without a network. Tests that
require live DNS MUST be tagged so they can be excluded from CI
(`@group network`, `#[ignore]`, `-short`, `network` marker, …).

Each vector file has the shape:

```json
{ "version": 1, "description": "...", "cases": [ { "id": "...", ... } ] }
```

`id` is stable across releases; a case is never re-purposed, only added or
removed.

---

## 10. Packages

| Ecosystem | Package                            | Namespace / module         |
| --------- | ---------------------------------- | -------------------------- |
| PHP       | `dns-lookup-pro/dns-lookup`        | `DnsLookupPro`             |
| Laravel   | `dns-lookup-pro/dns-laravel`       | `DnsLookupPro\Laravel`     |
| JS / TS   | `dns-lookup-pro`                   | ESM + CJS, bundled `.d.ts` |
| Python    | `dns-lookup-pro`                   | `dns_lookup_pro`           |
| Go        | `github.com/dns-lookup-pro/dns-go` | package `dns`              |
| Java      | `pro.dnslookup:dns`                | `pro.dnslookup`            |
| .NET      | `DnsLookupPro`                     | `DnsLookupPro`             |
| Rust      | `dns-lookup-pro`                   | crate `dns_lookup_pro`     |
| Ruby      | `dns-lookup-pro`                   | `DnsLookupPro`             |

All are MIT licensed and version in lockstep on the **minor** component: any
release implementing Specification v1 is `1.x.y`.

---

## 11. Laravel

`dns-lookup-pro/dns-laravel` MUST depend on `dns-lookup-pro/dns-lookup` and MUST
NOT reimplement any resolution logic. It adds only:

- `DnsServiceProvider` (auto-discovered)
- `Dns` facade
- `config/dns.php` — resolver, timeout, retries, cache TTL
- container binding of the client interface, so it can be swapped in tests
- an optional cache decorator using Laravel's cache store (off by default;
  when enabled it caches successful `Response`s keyed by
  `name|types|resolver`, honoring the smallest record TTL capped by the
  configured maximum)
- Artisan commands:
  - `dns:lookup {domain} {--type=A}`
  - `dns:all {domain}`
  - `dns:reverse {ip}`
  - `dns:propagation {domain} {--type=A}`

Commands MUST support `--json` for machine-readable output.

---

## 12. Reserved for v1.1

`diagnose(domain)` — a health report combining the primitives above
(resolution, IPv4/IPv6, nameserver agreement, MX, SPF, DMARC, CAA, TTL
sanity). Its output format is **not** specified here; implementations MUST NOT
ship a `diagnose()` under v1 that would later conflict.

---

## 13. Changelog

- **v1** (2026-08-17) — initial specification.
