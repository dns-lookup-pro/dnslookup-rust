//! A DNS lookup SDK: normalized records, custom resolvers, reverse lookup,
//! SPF/DMARC/DKIM helpers, and propagation checks across public resolvers.
//! **No dependencies.**
//!
//! It speaks DNS over the wire itself rather than wrapping the platform resolver,
//! which is what makes custom resolvers, honest TTLs, predictable errors and
//! propagation checks possible at all.
//!
//! # Getting started
//!
//! ```no_run
//! use dns_lookup_pro::{Client, RecordType};
//!
//! # fn main() -> Result<(), dns_lookup_pro::DnsError> {
//! let dns = Client::new();
//!
//! let response = dns.lookup("example.com", &[RecordType::A])?;
//! let mail = dns.mx("gmail.com")?;                          // sorted by priority
//! let reverse = dns.reverse("8.8.8.8")?;                    // → dns.google
//! let spread = dns.propagation("example.com", RecordType::A)?;
//! # Ok(())
//! # }
//! ```
//!
//! # The response
//!
//! Every lookup returns the same shape, whatever was asked. [`Response::records`]
//! is always a flat list, so one shape describes every response;
//! [`Response::by_type`] produces the grouped view when a caller wants it.
//!
//! Every record carries a [`Record::value`] — a canonical single-line
//! presentation built from the parsed fields, such as `"10 mail.example.com"` for
//! MX. It makes records comparable, diffable and loggable without special-casing
//! each type, and it is how propagation compares what different resolvers serve.
//!
//! # Errors
//!
//! Nothing returns a bare `false` to signal failure. Every failure is a
//! [`DnsError`] carrying a stable [`ErrorCode`]:
//!
//! ```no_run
//! use dns_lookup_pro::{Client, ErrorCode, RecordType};
//!
//! let dns = Client::new();
//!
//! match dns.lookup("example.invalid", &[RecordType::A]) {
//!     Ok(response) => println!("{} records", response.len()),
//!     Err(error) if error.is(ErrorCode::NxDomain) => println!("no such domain"),
//!     Err(error) => eprintln!("{}: {error}", error.code()),
//! }
//! ```
//!
//! An empty answer is not an error: a name that exists with no records of the
//! requested type returns an empty [`Response`]. [`Client::exists`] reports `true`
//! for such a name, because NODATA is not absence — only NXDOMAIN is.
//!
//! # Resolvers
//!
//! The default is `1.1.1.1`, not the host's configured resolver. Identical
//! behavior across environments matters more here than matching host
//! configuration, and TTL and propagation semantics are only meaningful against a
//! known server. Ask for the host's explicitly with
//! `Client::with_resolver("system")`.
//!
//! # Specification
//!
//! This crate implements DNS Lookup Pro SDK Specification v1, vendored under `spec/`.
//! The conformance vectors there are asserted by this crate's tests and by every
//! other DNS Lookup Pro implementation, so a lookup behaves identically in Rust, PHP,
//! JavaScript, Python, Go, Java, .NET and Ruby.

#![doc(html_root_url = "https://docs.rs/dns-lookup-pro/1.0.0")]

mod client;
pub mod domain;
mod error;
pub mod helpers;
pub mod ip;
pub mod message;
mod propagation;
mod punycode;
mod record;
mod resolver;
mod response;
mod transport;
mod types;

pub use client::{Client, DEFAULT_RETRIES, DEFAULT_TIMEOUT};
pub use error::{DnsError, ErrorCode, Result};
pub use helpers::{
    parse_dkim, parse_dmarc, parse_spf, parse_tags, DkimResult, DmarcResult, SpfResult,
};
pub use ip::ParsedIp;
pub use message::Message;
pub use propagation::{aggregate, PropagationResult, ResolverObservation};
pub use record::{
    ARecord, AaaaRecord, CaaRecord, Header, MxRecord, Record, SoaRecord, SrvRecord, TargetRecord,
    TxtRecord,
};
pub use resolver::{Resolver, DEFAULT_ADDRESS, DEFAULT_PORT, PRESETS, PRESETS_V6, PROPAGATION_SET};
pub use response::{Query, Response, ReverseResult};
pub use transport::{StdTransport, Transport};
pub use types::{RecordType, Status};

/// The version of the DNS Lookup Pro SDK Specification this crate implements.
pub const SPECIFICATION_VERSION: u32 = 1;
