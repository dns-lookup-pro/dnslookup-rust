//! Domain name normalization and validation (SPEC.md §2.1).
//!
//! Every name entering the crate passes through [`normalize`] before any socket
//! is opened, so an invalid domain never costs a network round trip.

use crate::error::{DnsError, Result};
use crate::punycode;

/// ASCII whitespace only. Rust's `str::trim` also strips Unicode spaces, which
/// the wire format cannot carry and which would let through names that other
/// implementations reject.
const WHITESPACE: [char; 6] = [' ', '\t', '\n', '\r', '\u{0b}', '\u{0c}'];

/// Lowercases, strips a trailing dot, converts to punycode, and validates.
///
/// # Errors
///
/// Returns [`crate::ErrorCode::InvalidDomain`] when the name cannot be looked up
/// as written.
pub fn normalize(input: &str) -> Result<String> {
    let mut name = input.trim_matches(WHITESPACE.as_slice()).to_string();

    if name.is_empty() {
        return Err(DnsError::invalid_domain(input, "it is empty"));
    }

    // A single trailing dot is the root marker and is dropped; anything more is a
    // malformed name rather than a stylistic choice.
    if name.ends_with('.') {
        name.pop();
    }

    if name.is_empty() {
        return Err(DnsError::invalid_domain(
            input,
            "the root domain cannot be looked up",
        ));
    }

    if !name.is_ascii() {
        // Lowercase before encoding: punycode is case-sensitive, so BÜCHER and
        // bücher must fold to the same label before conversion.
        name = punycode::to_ascii(&name.to_lowercase())
            .ok_or_else(|| DnsError::invalid_domain(input, "it cannot be converted to punycode"))?;

        if name.is_empty() {
            return Err(DnsError::invalid_domain(
                input,
                "it cannot be converted to punycode",
            ));
        }
    }

    name = name.to_ascii_lowercase();

    if name.len() > 253 {
        return Err(DnsError::invalid_domain(
            input,
            "it is longer than 253 characters",
        ));
    }

    let labels: Vec<&str> = name.split('.').collect();

    for label in &labels {
        if label.is_empty() {
            return Err(DnsError::invalid_domain(
                input,
                "it contains an empty label",
            ));
        }

        if label.len() > 63 {
            return Err(DnsError::invalid_domain(
                input,
                &format!("the label \"{label}\" is longer than 63 characters"),
            ));
        }

        if !is_valid_label(label) {
            return Err(DnsError::invalid_domain(
                input,
                &format!("the label \"{label}\" contains an invalid character"),
            ));
        }
    }

    // A fully numeric last label means an IP address was passed where a domain
    // belongs — a mistake worth naming rather than resolving.
    let last = labels.last().copied().unwrap_or_default();

    if !last.is_empty() && last.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(DnsError::invalid_domain(
            input,
            "it looks like an IP address",
        ));
    }

    Ok(name)
}

/// Whether the name would normalize successfully.
pub fn is_valid(input: &str) -> bool {
    normalize(input).is_ok()
}

/// Prepends a label to a domain: `_dmarc`, `<selector>._domainkey`.
///
/// # Errors
///
/// Returns [`crate::ErrorCode::InvalidDomain`] when either part is invalid.
pub(crate) fn prefixed(prefix: &str, domain: &str) -> Result<String> {
    let base = normalize(domain)?;

    normalize(&format!("{prefix}.{base}"))
}

/// Labels may contain an underscore: `_dmarc`, `_domainkey` and SRV names need it.
fn is_valid_label(label: &str) -> bool {
    let bytes = label.as_bytes();

    let is_inner = |byte: u8| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'-'
    };
    let is_edge = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_';

    match bytes {
        [] => false,
        [only] => is_edge(*only),
        [first, middle @ .., last] => {
            is_edge(*first) && is_edge(*last) && middle.iter().copied().all(is_inner)
        }
    }
}
