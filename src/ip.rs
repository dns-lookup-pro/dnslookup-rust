//! IP address parsing, canonical text, and reverse-lookup names.
//!
//! See SPEC.md §2.2, §3.5 and §5.2. Parsing and formatting are done here rather
//! than with [`std::net::IpAddr`] so the output matches the other DNS Lookup Pro
//! implementations exactly: v1 always writes eight hex groups, including for
//! IPv4-mapped addresses, and rejects IPv4 octets with leading zeros.

use crate::error::{DnsError, Result};

/// An address in the three forms this crate needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedIp {
    /// 4 or 6.
    pub family: u8,
    /// Four bytes for IPv4, sixteen for IPv6.
    pub bytes: Vec<u8>,
    /// Dotted-quad, or RFC 5952 text for IPv6.
    pub canonical: String,
    /// The `in-addr.arpa` / `ip6.arpa` name whose PTR records name this address.
    pub arpa: String,
}

/// Parses an IPv4 or IPv6 literal.
///
/// Surrounding whitespace is not trimmed: a padded address is a caller mistake
/// worth reporting.
///
/// # Errors
///
/// Returns [`crate::ErrorCode::InvalidIpAddress`] when the value is not an IP.
pub fn parse(input: &str) -> Result<ParsedIp> {
    if let Some(octets) = parse_v4(input) {
        let canonical = octets
            .iter()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join(".");

        let arpa = octets
            .iter()
            .rev()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join(".");

        return Ok(ParsedIp {
            family: 4,
            bytes: octets.to_vec(),
            canonical,
            arpa: format!("{arpa}.in-addr.arpa"),
        });
    }

    let groups = parse_v6(input).ok_or_else(|| DnsError::invalid_ip(input))?;

    let mut bytes = Vec::with_capacity(16);

    for group in groups {
        bytes.push((group >> 8) as u8);
        bytes.push((group & 0xFF) as u8);
    }

    let nibbles: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    let arpa: Vec<String> = nibbles.chars().rev().map(|c| c.to_string()).collect();

    Ok(ParsedIp {
        family: 6,
        bytes,
        canonical: format_v6(&groups),
        arpa: format!("{}.ip6.arpa", arpa.join(".")),
    })
}

/// Whether the value parses as an IP address.
pub fn is_valid(input: &str) -> bool {
    parse(input).is_ok()
}

/// RFC 5952 canonical text.
///
/// Lowercase hex, no leading zeros, the longest run of zero groups replaced by
/// `::` — leftmost on a tie, and never a run of one.
pub fn format_v6(groups: &[u16; 8]) -> String {
    let mut best_start: isize = -1;
    let mut best_length = 0usize;
    let mut start: isize = -1;
    let mut length = 0usize;

    // One step past the last group, so a zero run reaching the end is still
    // closed by the bookkeeping below.
    for index in 0..=8 {
        if groups.get(index).is_some_and(|&group| group == 0) {
            if start < 0 {
                start = index as isize;
            }

            length += 1;
            continue;
        }

        // Strictly greater keeps the leftmost run when two runs tie.
        if length > best_length {
            best_length = length;
            best_start = start;
        }

        start = -1;
        length = 0;
    }

    let to_hex = |part: &[u16]| {
        part.iter()
            .map(|group| format!("{group:x}"))
            .collect::<Vec<_>>()
            .join(":")
    };

    if best_length < 2 {
        return to_hex(groups);
    }

    let head = best_start as usize;

    format!(
        "{}::{}",
        to_hex(&groups[..head]),
        to_hex(&groups[head + best_length..])
    )
}

/// Formats four raw bytes of A rdata.
pub(crate) fn format_v4_bytes(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(u8::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

/// Formats sixteen raw bytes of AAAA rdata.
pub(crate) fn format_v6_bytes(bytes: &[u8]) -> String {
    let mut groups = [0u16; 8];

    for (index, group) in groups.iter_mut().enumerate() {
        *group = (u16::from(bytes[index * 2]) << 8) | u16::from(bytes[index * 2 + 1]);
    }

    format_v6(&groups)
}

fn parse_v4(input: &str) -> Option<[u8; 4]> {
    let parts: Vec<&str> = input.split('.').collect();

    if parts.len() != 4 {
        return None;
    }

    let mut octets = [0u8; 4];

    for (index, part) in parts.iter().enumerate() {
        if part.is_empty() || part.len() > 3 || !part.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }

        // A leading zero means octal to some parsers and decimal to others; the
        // disagreement is a security bug, so it is rejected outright.
        if part.len() > 1 && part.starts_with('0') {
            return None;
        }

        octets[index] = part.parse::<u8>().ok()?;
    }

    Some(octets)
}

fn parse_v6(input: &str) -> Option<[u16; 8]> {
    if !input.contains(':') {
        return None;
    }

    let mut text = input.to_string();

    // An IPv4 tail (::ffff:1.2.3.4) becomes two hex groups before anything else
    // is decided.
    if let Some(at) = text.rfind(':') {
        let tail = &text[at + 1..];

        if tail.contains('.') {
            let octets = parse_v4(tail)?;
            let high = (u16::from(octets[0]) << 8) | u16::from(octets[1]);
            let low = (u16::from(octets[2]) << 8) | u16::from(octets[3]);

            text = format!("{}{high:x}:{low:x}", &text[..at + 1]);
        }
    }

    let halves: Vec<&str> = text.split("::").collect();

    if halves.len() > 2 {
        return None;
    }

    let parse_part = |part: &str| -> Option<Vec<u16>> {
        if part.is_empty() {
            return Some(Vec::new());
        }

        let mut groups = Vec::new();

        for piece in part.split(':') {
            if piece.is_empty()
                || piece.len() > 4
                || !piece.bytes().all(|byte| byte.is_ascii_hexdigit())
            {
                return None;
            }

            groups.push(u16::from_str_radix(piece, 16).ok()?);
        }

        Some(groups)
    };

    let head = parse_part(halves[0])?;

    let all = if halves.len() == 1 {
        if head.len() != 8 {
            return None;
        }

        head
    } else {
        let tail = parse_part(halves[1])?;
        let missing = 8usize.checked_sub(head.len() + tail.len())?;

        // "::" must stand for at least one group; 1:2:3:4:5:6:7::8 is not valid.
        if missing < 1 {
            return None;
        }

        let mut groups = head;
        groups.extend(std::iter::repeat(0).take(missing));
        groups.extend(tail);
        groups
    };

    all.try_into().ok()
}
