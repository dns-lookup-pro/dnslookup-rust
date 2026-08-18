//! Record types and response statuses (SPEC.md §2.3, §4.3).

use std::fmt;
use std::str::FromStr;

use crate::error::{DnsError, Result};

/// One of the ten record types of Specification v1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RecordType {
    /// IPv4 address.
    A,
    /// IPv6 address.
    Aaaa,
    /// Canonical name (alias).
    Cname,
    /// Mail exchanger.
    Mx,
    /// Free-form text.
    Txt,
    /// Authoritative nameserver.
    Ns,
    /// Start of authority.
    Soa,
    /// Service location.
    Srv,
    /// Certification authority authorization.
    Caa,
    /// Reverse mapping.
    Ptr,
}

impl RecordType {
    /// Every supported type, in a stable order.
    pub const SUPPORTED: [Self; 10] = [
        Self::A,
        Self::Aaaa,
        Self::Cname,
        Self::Mx,
        Self::Txt,
        Self::Ns,
        Self::Soa,
        Self::Srv,
        Self::Caa,
        Self::Ptr,
    ];

    /// What [`crate::Client::all`] queries — PTR is meaningless for a forward name.
    pub const ALL: [Self; 9] = [
        Self::A,
        Self::Aaaa,
        Self::Cname,
        Self::Mx,
        Self::Txt,
        Self::Ns,
        Self::Soa,
        Self::Srv,
        Self::Caa,
    ];

    /// The presentation name, uppercase.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::Aaaa => "AAAA",
            Self::Cname => "CNAME",
            Self::Mx => "MX",
            Self::Txt => "TXT",
            Self::Ns => "NS",
            Self::Soa => "SOA",
            Self::Srv => "SRV",
            Self::Caa => "CAA",
            Self::Ptr => "PTR",
        }
    }

    /// The numeric type used on the wire.
    pub const fn code(self) -> u16 {
        match self {
            Self::A => 1,
            Self::Ns => 2,
            Self::Cname => 5,
            Self::Soa => 6,
            Self::Ptr => 12,
            Self::Mx => 15,
            Self::Txt => 16,
            Self::Aaaa => 28,
            Self::Srv => 33,
            Self::Caa => 257,
        }
    }

    /// The type for a wire code, or `None` outside Specification v1.
    pub fn from_code(code: u16) -> Option<Self> {
        Self::SUPPORTED.into_iter().find(|one| one.code() == code)
    }

    /// Parses a type name in any casing.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ErrorCode::UnsupportedRecordType`] for anything outside
    /// the supported set.
    pub fn parse(value: &str) -> Result<Self> {
        let upper = value.trim().to_ascii_uppercase();

        Self::SUPPORTED
            .into_iter()
            .find(|one| one.as_str() == upper)
            .ok_or_else(|| {
                let supported = Self::SUPPORTED
                    .iter()
                    .map(|one| one.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");

                DnsError::unsupported_type(value, &supported)
            })
    }
}

impl fmt::Display for RecordType {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for RecordType {
    type Err = DnsError;

    fn from_str(value: &str) -> Result<Self> {
        Self::parse(value)
    }
}

/// Response status, derived from the reply's RCODE.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Status {
    /// The query succeeded. Zero records means NODATA, not absence.
    NoError,
    /// The name does not exist.
    NxDomain,
    /// The resolver reported a server failure.
    ServFail,
    /// The resolver refused to answer.
    Refused,
    /// The resolver could not parse the query.
    FormErr,
    /// The resolver does not implement the query.
    NotImp,
    /// No reply arrived in time.
    Timeout,
    /// An RCODE this crate does not model more precisely.
    Other,
}

impl Status {
    /// The status name as it appears in serialized form.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoError => "NOERROR",
            Self::NxDomain => "NXDOMAIN",
            Self::ServFail => "SERVFAIL",
            Self::Refused => "REFUSED",
            Self::FormErr => "FORMERR",
            Self::NotImp => "NOTIMP",
            Self::Timeout => "TIMEOUT",
            Self::Other => "OTHER",
        }
    }

    /// Maps a reply's RCODE to a status.
    pub const fn from_rcode(rcode: u8) -> Self {
        match rcode {
            0 => Self::NoError,
            1 => Self::FormErr,
            2 => Self::ServFail,
            3 => Self::NxDomain,
            4 => Self::NotImp,
            5 => Self::Refused,
            _ => Self::Other,
        }
    }
}

impl fmt::Display for Status {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Normalizes the type argument accepted throughout the client.
///
/// Preserves the caller's order but drops repeats — querying the same type twice
/// would duplicate every record in the merged response.
pub(crate) fn dedupe(types: &[RecordType]) -> Vec<RecordType> {
    let mut seen: Vec<RecordType> = Vec::with_capacity(types.len());

    for one in types {
        if !seen.contains(one) {
            seen.push(*one);
        }
    }

    seen
}
