//! The failure taxonomy of SPEC.md §6.
//!
//! Every failure is a [`DnsError`] carrying a stable [`ErrorCode`]. Match on the
//! code rather than on the message, which is free to change.

use std::fmt;

/// The stable machine-readable identifier carried by every failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    /// The domain failed SPEC.md §2.1 validation; returned before any network I/O.
    InvalidDomain,
    /// The value given to [`crate::Client::reverse`] is not a valid IP address.
    InvalidIpAddress,
    /// The requested record type is outside Specification v1.
    UnsupportedRecordType,
    /// The resolver answered authoritatively that the name does not exist.
    NxDomain,
    /// The resolver reported a server failure (RCODE 2).
    ServFail,
    /// No usable reply arrived within the timeout, on any attempt.
    Timeout,
    /// A socket failed, the reply was malformed, or the RCODE was one this crate
    /// does not model more precisely.
    ResolverFailure,
}

impl ErrorCode {
    /// The identifier as it appears in the specification and in serialized form.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidDomain => "InvalidDomain",
            Self::InvalidIpAddress => "InvalidIpAddress",
            Self::UnsupportedRecordType => "UnsupportedRecordType",
            Self::NxDomain => "NxDomain",
            Self::ServFail => "ServFail",
            Self::Timeout => "Timeout",
            Self::ResolverFailure => "ResolverFailure",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// A DNS lookup failure.
///
/// Nothing in this crate returns a bare `false` or `None` to signal a failure
/// covered by [`ErrorCode`]; the one exception is a genuinely absent record, such
/// as an address with no PTR or a domain with no SPF.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsError {
    code: ErrorCode,
    message: String,
    name: Option<String>,
    record_type: Option<String>,
    resolver: Option<String>,
}

impl DnsError {
    /// Builds an error with no query context.
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            name: None,
            record_type: None,
            resolver: None,
        }
    }

    /// Attaches the name being looked up.
    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    /// Attaches the record type being looked up.
    #[must_use]
    pub fn with_type(mut self, record_type: impl Into<String>) -> Self {
        self.record_type = Some(record_type.into());
        self
    }

    /// Attaches the resolver that was queried.
    #[must_use]
    pub fn with_resolver(mut self, resolver: impl Into<String>) -> Self {
        self.resolver = Some(resolver.into());
        self
    }

    /// The stable identifier from SPEC.md §6.1.
    pub const fn code(&self) -> ErrorCode {
        self.code
    }

    /// A human-readable description, safe to show a user.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// The name being looked up, when the failure relates to a query.
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// The record type being looked up.
    pub fn record_type(&self) -> Option<&str> {
        self.record_type.as_deref()
    }

    /// The resolver that was queried.
    pub fn resolver(&self) -> Option<&str> {
        self.resolver.as_deref()
    }

    /// True when this is the given code — the common shape of a match.
    pub fn is(&self, code: ErrorCode) -> bool {
        self.code == code
    }

    pub(crate) fn invalid_domain(input: &str, reason: &str) -> Self {
        Self::new(
            ErrorCode::InvalidDomain,
            format!("\"{input}\" is not a valid domain name: {reason}."),
        )
        .with_name(input)
    }

    pub(crate) fn invalid_ip(input: &str) -> Self {
        Self::new(
            ErrorCode::InvalidIpAddress,
            format!("\"{input}\" is not a valid IPv4 or IPv6 address."),
        )
    }

    pub(crate) fn unsupported_type(input: &str, supported: &str) -> Self {
        Self::new(
            ErrorCode::UnsupportedRecordType,
            format!("Record type \"{input}\" is not supported. Supported types: {supported}."),
        )
        .with_type(input)
    }

    pub(crate) fn nx_domain(name: &str, record_type: &str, resolver: &str) -> Self {
        Self::new(
            ErrorCode::NxDomain,
            format!("The domain \"{name}\" does not exist (NXDOMAIN from {resolver})."),
        )
        .with_name(name)
        .with_type(record_type)
        .with_resolver(resolver)
    }

    pub(crate) fn serv_fail(name: &str, record_type: &str, resolver: &str) -> Self {
        Self::new(
            ErrorCode::ServFail,
            format!("The resolver {resolver} returned SERVFAIL for {record_type} {name}."),
        )
        .with_name(name)
        .with_type(record_type)
        .with_resolver(resolver)
    }

    pub(crate) fn timeout(
        name: &str,
        record_type: &str,
        resolver: &str,
        timeout_secs: f64,
        attempts: u32,
    ) -> Self {
        let plural = if attempts == 1 { "" } else { "s" };

        Self::new(
            ErrorCode::Timeout,
            format!(
                "No reply from {resolver} for {record_type} {name} \
                 after {attempts} attempt{plural} of {timeout_secs:.1}s."
            ),
        )
        .with_name(name)
        .with_type(record_type)
        .with_resolver(resolver)
    }

    pub(crate) fn resolver_failure(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::ResolverFailure, message)
    }

    pub(crate) fn malformed(reason: &str) -> Self {
        Self::new(
            ErrorCode::ResolverFailure,
            format!("Malformed DNS reply: {reason}."),
        )
    }
}

impl fmt::Display for DnsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for DnsError {}

/// The result of any operation that can fail.
pub type Result<T> = std::result::Result<T, DnsError>;
