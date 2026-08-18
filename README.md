# dns-lookup-pro

[![crates.io](https://img.shields.io/crates/v/dns-lookup-pro.svg)](https://crates.io/crates/dns-lookup-pro)
[![docs.rs](https://img.shields.io/docsrs/dns-lookup-pro)](https://docs.rs/dns-lookup-pro)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A DNS lookup SDK for Rust: normalized records, custom resolvers, reverse lookup,
SPF/DMARC/DKIM helpers, and propagation checks across public resolvers.
**Zero dependencies.**

It speaks DNS over the wire itself rather than wrapping the platform resolver,
which is what makes custom resolvers, honest TTLs, predictable errors and
propagation checks possible at all.

```rust
use dns_lookup_pro::{Client, RecordType};

let dns = Client::new();

dns.lookup("example.com", &[RecordType::A])?;
dns.lookup("example.com", &[RecordType::A, RecordType::Aaaa, RecordType::Mx])?;
dns.all("example.com")?;                            // every forward type at once
dns.reverse("8.8.8.8")?;                            // → dns.google
dns.propagation("example.com", RecordType::A)?;     // do five public resolvers agree?
```

## Install

```sh
cargo add dns-lookup-pro
```

Rust 1.70+. The API is synchronous; `propagation` runs its five queries on
scoped threads, so it costs one round trip rather than five.

## The response

Every lookup returns the same shape, whatever was asked:

```rust
let response = dns.lookup("example.com", &[RecordType::Mx])?;

response.records;        // Vec<Record>
response.status;          // Status::NoError
response.resolver;        // "1.1.1.1"
response.duration_ms;     // 21
response.query.name;      // "example.com"

response.to_json();
```

```json
{
  "query": { "name": "example.com", "type": "MX", "types": ["MX"] },
  "status": "NOERROR",
  "records": [
    {
      "type": "MX",
      "name": "example.com",
      "ttl": 300,
      "value": "10 mail.example.com",
      "priority": 10,
      "target": "mail.example.com"
    }
  ],
  "resolver": "1.1.1.1",
  "duration_ms": 21
}
```

`records` is always a flat `Vec`, so one shape describes every response:

```rust
response.by_type();               // BTreeMap<RecordType, Vec<&Record>>
response.of_type(RecordType::A);
response.values();                // Vec<String>
response.first();
response.is_empty();

for record in &response {
    println!("{} {}", record.record_type(), record.value());
}
```

### Every record carries a `value`

`Record::value()` is a canonical single-line presentation built from the parsed
fields — `"10 mail.example.com"` for MX, `0 issue "letsencrypt.org"` for CAA,
`"93.184.216.34"` for A. It makes records comparable, diffable and loggable
without special-casing each type, and it is how propagation compares what
different resolvers serve.

`Record` is an enum, not a trait object: the ten types are fixed by the
specification, so you can match exhaustively and the compiler checks you did.

```rust
for record in &dns.mx("gmail.com")? {
    if let Record::Mx(mx) = record {
        println!("{} {}", mx.priority, mx.target);
    }
}
```

IPv6 addresses come back in RFC 5952 canonical form, TXT records are joined
across the 255-byte character-string boundary, and every name is lowercased with
the trailing dot removed.

## Shortcuts

```rust
dns.a("example.com")?;
dns.aaaa("example.com")?;
dns.cname("www.example.com")?;
dns.mx("gmail.com")?;                // sorted by priority
dns.txt("example.com")?;
dns.ns("example.com")?;
dns.soa("example.com")?;
dns.srv("_sip._tcp.example.com")?;   // sorted by priority, then weight desc
dns.caa("example.com")?;

dns.nameservers("example.com")?;     // Vec<String>, sorted
```

## Reverse lookup

```rust
let result = dns.reverse("8.8.8.8")?;

result.hostname();    // Some("dns.google")
result.hostnames;     // ["dns.google"]
result.ttl;           // Some(86400)
result.found();       // true
```

IPv4 and IPv6 both work, in any textual form. An address with no PTR record is a
normal answer, not an error: `hostname()` is `None` and `found()` is false.

## Email DNS

```rust
if let Some(spf) = dns.spf("google.com")? {
    spf.record;          // "v=spf1 include:_spf.google.com ~all"
    spf.mechanisms;
    spf.all;             // Some("~all")
    spf.is_ambiguous();  // true when the domain publishes more than one
}

if let Some(dmarc) = dns.dmarc("google.com")? {
    dmarc.policy();      // Some("reject")
    dmarc.percentage();  // 100
}

if let Some(dkim) = dns.dkim("example.com", "default")? {
    dkim.public_key();
    dkim.is_revoked();
}
```

All three return `Ok(None)` when the record is absent — including when the
`_dmarc` or `_domainkey` name does not exist at all, which is the normal case
rather than an error.

## Existence

```rust
dns.exists("example.com")?;                  // does the name resolve to anything?
dns.has("example.com", RecordType::Mx)?;     // does it have this record type?
```

`exists` is `true` for a name that exists but publishes no records (NODATA). A
timeout or server failure still returns an error — a broken resolver is not
evidence that a name is absent.

## Propagation

Ask five public resolvers the same question and see whether they agree. The
queries run concurrently.

```rust
let result = dns.propagation("example.com", RecordType::A)?;

result.consistent;   // true
result.expected;     // ["93.184.216.34"]
result.succeeded;    // 5
result.agreement;    // 5

for observation in result.disagreeing() {
    eprintln!("{} still serves {:?}", observation.resolver, observation.answer);
}
```

Answers are sorted before comparison, so round-robin ordering is not mistaken
for disagreement. A resolver that fails is excluded from the vote rather than
counted as a dissenter, and `propagation` returns no error because one resolver
was unreachable.

## Configuration

```rust
use std::time::Duration;

let dns = Client::new()
    .with_resolver("cloudflare")?
    .with_timeout(Duration::from_secs(5))?   // per attempt
    .with_retries(1);                        // additional attempts after the first
```

The builders return a configured copy, so a `Client` shared between threads
cannot be reconfigured underneath them. `Client` is `Clone` and cheap to copy.

| Preset       | Address          |
| ------------ | ---------------- |
| `cloudflare` | `1.1.1.1`        |
| `google`     | `8.8.8.8`        |
| `quad9`      | `9.9.9.9`        |
| `opendns`    | `208.67.222.222` |
| `adguard`    | `94.140.14.14`   |

```rust
Client::new().with_resolver("quad9")?;
Client::new().with_resolver("192.168.1.1:5353")?;
Client::new().with_resolver("[2606:4700:4700::1111]:53")?;
Client::new().with_resolver("system")?;   // the host's configured resolver
```

**The default is `1.1.1.1`, not the system resolver.** Identical behavior across
environments matters more than matching host configuration, and TTL and
propagation semantics are only meaningful against a known server. Whatever you
choose, `response.resolver` reports the address actually used.

## Errors

Nothing returns a bare `false` to signal failure. Every failure is a `DnsError`
with a stable `ErrorCode`:

```rust
use dns_lookup_pro::{Client, ErrorCode, RecordType};

match Client::new().lookup("example.invalid", &[RecordType::A]) {
    Ok(response) => println!("{} records", response.len()),
    Err(error) if error.is(ErrorCode::NxDomain) => println!("no such domain"),
    Err(error) => eprintln!("{}: {error}", error.code()),
}
```

| Code                    | Meaning                                                |
| ----------------------- | ------------------------------------------------------ |
| `InvalidDomain`         | malformed domain — returned before any network I/O    |
| `InvalidIpAddress`      | `reverse` was given something that is not an IP        |
| `UnsupportedRecordType` | the record type is outside the supported set           |
| `NxDomain`              | the name does not exist                                |
| `ServFail`              | the resolver reported a server failure                 |
| `Timeout`               | no reply within the timeout, on any attempt            |
| `ResolverFailure`       | socket failure, malformed reply, or an unhandled RCODE |

An empty answer is **not** an error: a name that exists with no records of the
requested type returns an empty `Response`.

## Testing against it

Implement `Transport` and hand it to the client:

```rust
use std::sync::Arc;
use dns_lookup_pro::{Client, Resolver, Result, Transport};
use std::time::Duration;

struct Canned(Vec<u8>);

impl Transport for Canned {
    fn send(&self, _: &Resolver, _: &[u8], _: Duration, _: bool) -> Result<Option<Vec<u8>>> {
        Ok(Some(self.0.clone()))
    }
}

let dns = Client::new().with_transport(Arc::new(Canned(canned_packet)));
```

## Specification and conformance

This crate implements **DNS Lookup Pro SDK Specification v1**, vendored at
[`spec/SPEC.md`](spec/SPEC.md). The 237 conformance cases in
[`spec/vectors/`](spec/vectors/) — domain normalization, IP canonicalization,
real hex-encoded DNS packets, `value` presentation, helper parsing, propagation
aggregation, resolver strings and the error taxonomy — are asserted by this
crate's own tests, and by every other DNS Lookup Pro implementation.

```sh
cargo test                          # offline, no network
cargo test --features network-tests # live public resolvers
```

## What v1 does not do

DNSSEC validation, DNS-over-HTTPS/TLS, zone transfers, and caching are out of
scope. `diagnose` — a combined health report — is reserved for v1.1.

## License

MIT. See [LICENSE](LICENSE).
