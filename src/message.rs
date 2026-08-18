//! DNS wire format: building queries and decoding replies (SPEC.md §5, §7.1).
//!
//! The decoder is deliberately strict about structure — a packet that ends
//! mid-record or contains a compression loop is a `ResolverFailure` rather than a
//! partial answer — and deliberately lenient about content: an answer of a type
//! outside Specification v1 is skipped, not fatal.

use std::collections::HashSet;

use crate::error::{DnsError, Result};
use crate::ip::{format_v4_bytes, format_v6_bytes};
use crate::record::{
    ARecord, AaaaRecord, CaaRecord, Header, MxRecord, Record, SoaRecord, SrvRecord, TargetRecord,
    TxtRecord,
};
use crate::types::{RecordType, Status};

const HEADER_LENGTH: usize = 12;

/// A decoded reply.
///
/// Carries the header fields the client acts on plus the normalized records of
/// the ANSWER section. The AUTHORITY and ADDITIONAL sections are not decoded —
/// SPEC.md §4.4 keeps them out of [`crate::Response::records`], and nothing in v1
/// needs them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// The transaction id echoed from the query.
    pub id: u16,
    /// The reply's RCODE.
    pub rcode: u8,
    /// Whether the TC bit is set.
    pub truncated: bool,
    /// The question this reply claims to answer.
    pub question_name: String,
    /// The question's numeric type.
    pub question_type: u16,
    /// The ANSWER section, normalized.
    pub records: Vec<Record>,
}

impl Message {
    /// The status this reply's RCODE maps to.
    pub fn status(&self) -> Status {
        Status::from_rcode(self.rcode)
    }

    /// Whether the reply answers the question that was asked.
    ///
    /// Anything else is discarded and the attempt retried (SPEC.md §6.2).
    pub fn matches(&self, id: u16, name: &str, type_code: u16) -> bool {
        self.id == id
            && self.question_type == type_code
            && self.question_name.eq_ignore_ascii_case(name)
    }
}

/// Builds a standard recursive query.
///
/// v1 sends no EDNS0 OPT record — large answers are handled by the TCP fallback
/// the client performs when a reply arrives truncated.
///
/// # Errors
///
/// Returns [`crate::ErrorCode::InvalidDomain`] when a label cannot be encoded.
pub fn encode_query(id: u16, name: &str, record_type: RecordType) -> Result<Vec<u8>> {
    let mut packet = Vec::with_capacity(HEADER_LENGTH + name.len() + 6);

    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&0x0100u16.to_be_bytes()); // QR=0, opcode=0, RD=1
    packet.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    packet.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    packet.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    packet.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    packet.extend_from_slice(&encode_name(name)?);
    packet.extend_from_slice(&record_type.code().to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN

    Ok(packet)
}

/// Encodes a name as uncompressed length-prefixed labels.
///
/// # Errors
///
/// Returns [`crate::ErrorCode::InvalidDomain`] when a label is empty or too long.
pub fn encode_name(name: &str) -> Result<Vec<u8>> {
    if name.is_empty() || name == "." {
        return Ok(vec![0]);
    }

    let mut encoded = Vec::with_capacity(name.len() + 2);

    for label in name.split('.') {
        let bytes = label.as_bytes();

        if bytes.is_empty() || bytes.len() > 63 {
            return Err(DnsError::invalid_domain(
                name,
                "a label is empty or longer than 63 bytes",
            ));
        }

        encoded.push(bytes.len() as u8);
        encoded.extend_from_slice(bytes);
    }

    encoded.push(0);

    Ok(encoded)
}

/// Decodes a reply packet into normalized records.
///
/// # Errors
///
/// Returns [`crate::ErrorCode::ResolverFailure`] for a structurally malformed
/// packet.
pub fn decode(packet: &[u8]) -> Result<Message> {
    if packet.len() < HEADER_LENGTH {
        return Err(DnsError::malformed(&format!(
            "reply is {} bytes, shorter than a DNS header",
            packet.len()
        )));
    }

    let id = read_u16(packet, 0)?;
    let flags = read_u16(packet, 2)?;
    let question_count = read_u16(packet, 4)?;
    let answer_count = read_u16(packet, 6)?;

    let mut offset = HEADER_LENGTH;
    let mut question_name = String::new();
    let mut question_type = 0u16;

    if question_count > 0 {
        let (name, after) = read_name(packet, offset)?;
        question_name = name;
        offset = after;

        if offset + 4 > packet.len() {
            return Err(DnsError::malformed(
                "reply ends inside the question section",
            ));
        }

        question_type = read_u16(packet, offset)?;
        offset += 4;

        // Additional questions are legal but never sent by this client; skip them
        // so the answer section is still located correctly.
        for _ in 1..question_count {
            let (_, after) = read_name(packet, offset)?;
            offset = after + 4;
        }
    }

    let mut records = Vec::with_capacity(answer_count as usize);

    for _ in 0..answer_count {
        let (record, after) = read_record(packet, offset)?;
        offset = after;

        if let Some(record) = record {
            records.push(record);
        }
    }

    Ok(Message {
        id,
        rcode: (flags & 0x0F) as u8,
        truncated: flags & 0x0200 != 0,
        question_name,
        question_type,
        records,
    })
}

/// Reads one record. `None` means the type is outside Specification v1.
fn read_record(packet: &[u8], start: usize) -> Result<(Option<Record>, usize)> {
    let (name, mut offset) = read_name(packet, start)?;

    if offset + 10 > packet.len() {
        return Err(DnsError::malformed("reply ends inside a record header"));
    }

    let type_code = read_u16(packet, offset)?;
    // The TTL is read as two 16-bit halves so it is always unsigned.
    let ttl =
        (u32::from(read_u16(packet, offset + 4)?) << 16) | u32::from(read_u16(packet, offset + 6)?);
    let rd_length = read_u16(packet, offset + 8)? as usize;
    offset += 10;

    if offset + rd_length > packet.len() {
        return Err(DnsError::malformed(
            "a record claims more data than the reply contains",
        ));
    }

    let after = offset + rd_length;

    let Some(record_type) = RecordType::from_code(type_code) else {
        return Ok((None, after));
    };

    let header = Header::new(name, Some(ttl));
    let record = read_rdata(packet, record_type, header, offset, rd_length)?;

    Ok((Some(record), after))
}

fn read_rdata(
    packet: &[u8],
    record_type: RecordType,
    header: Header,
    start: usize,
    length: usize,
) -> Result<Record> {
    let end = start + length;

    let record = match record_type {
        RecordType::A => {
            expect_length(record_type, length, 4)?;

            Record::A(ARecord {
                header,
                address: format_v4_bytes(&packet[start..end]),
            })
        }
        RecordType::Aaaa => {
            expect_length(record_type, length, 16)?;

            Record::Aaaa(AaaaRecord {
                header,
                address: format_v6_bytes(&packet[start..end]),
            })
        }
        RecordType::Cname => Record::Cname(TargetRecord {
            header,
            target: read_name(packet, start)?.0,
        }),
        RecordType::Ns => Record::Ns(TargetRecord {
            header,
            target: read_name(packet, start)?.0,
        }),
        RecordType::Ptr => Record::Ptr(TargetRecord {
            header,
            target: read_name(packet, start)?.0,
        }),
        RecordType::Mx => {
            if length < 3 {
                return Err(DnsError::malformed("an MX record is too short"));
            }

            Record::Mx(MxRecord {
                header,
                priority: read_u16(packet, start)?,
                target: read_name(packet, start + 2)?.0,
            })
        }
        RecordType::Txt => Record::Txt(TxtRecord {
            header,
            chunks: read_character_strings(packet, start, end)?,
        }),
        RecordType::Soa => {
            let (mname, offset) = read_name(packet, start)?;
            let (rname, offset) = read_name(packet, offset)?;

            if offset + 20 > end {
                return Err(DnsError::malformed("an SOA record is too short"));
            }

            Record::Soa(SoaRecord {
                header,
                mname,
                rname,
                serial: read_u32(packet, offset)?,
                refresh: read_u32(packet, offset + 4)?,
                retry: read_u32(packet, offset + 8)?,
                expire: read_u32(packet, offset + 12)?,
                minimum: read_u32(packet, offset + 16)?,
            })
        }
        RecordType::Srv => {
            if length < 7 {
                return Err(DnsError::malformed("an SRV record is too short"));
            }

            Record::Srv(SrvRecord {
                header,
                priority: read_u16(packet, start)?,
                weight: read_u16(packet, start + 2)?,
                port: read_u16(packet, start + 4)?,
                target: read_name(packet, start + 6)?.0,
            })
        }
        RecordType::Caa => {
            if length < 2 {
                return Err(DnsError::malformed("a CAA record is too short"));
            }

            let flags = packet[start];
            let tag_length = packet[start + 1] as usize;

            if start + 2 + tag_length > end {
                return Err(DnsError::malformed(
                    "a CAA record declares a tag longer than the record",
                ));
            }

            Record::Caa(CaaRecord {
                header,
                flags,
                tag: String::from_utf8_lossy(&packet[start + 2..start + 2 + tag_length])
                    .to_lowercase(),
                caa_value: String::from_utf8_lossy(&packet[start + 2 + tag_length..end])
                    .into_owned(),
            })
        }
    };

    Ok(record)
}

/// Reads a sequence of length-prefixed character-strings, as TXT rdata is
/// structured.
fn read_character_strings(packet: &[u8], start: usize, end: usize) -> Result<Vec<String>> {
    let mut chunks = Vec::new();
    let mut offset = start;

    while offset < end {
        let length = packet[offset] as usize;
        offset += 1;

        if offset + length > end {
            return Err(DnsError::malformed(
                "a TXT string runs past the end of its record",
            ));
        }

        chunks.push(String::from_utf8_lossy(&packet[offset..offset + length]).into_owned());
        offset += length;
    }

    Ok(chunks)
}

/// Reads a possibly-compressed name, lowercased and without a trailing dot.
///
/// The returned offset is just past the name *as written at* `start` — for a
/// compressed name that is two bytes on, not the end of what it pointed at.
fn read_name(packet: &[u8], start: usize) -> Result<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut visited: HashSet<usize> = HashSet::new();
    let mut offset = start;
    let mut after: Option<usize> = None;

    loop {
        if offset >= packet.len() {
            return Err(DnsError::malformed("a name runs past the end of the reply"));
        }

        let marker = packet[offset];

        if marker == 0 {
            after.get_or_insert(offset + 1);
            break;
        }

        if marker & 0xC0 == 0xC0 {
            if offset + 1 >= packet.len() {
                return Err(DnsError::malformed(
                    "a compression pointer runs past the end of the reply",
                ));
            }

            let target = ((usize::from(marker) & 0x3F) << 8) | usize::from(packet[offset + 1]);
            after.get_or_insert(offset + 2);

            // Following a pointer twice means the packet points at itself,
            // directly or through a cycle. Stop rather than spin.
            if !visited.insert(target) {
                return Err(DnsError::malformed("a compression pointer loops"));
            }

            if target >= packet.len() {
                return Err(DnsError::malformed(
                    "a compression pointer targets past the end of the reply",
                ));
            }

            offset = target;
            continue;
        }

        if marker & 0xC0 != 0 {
            return Err(DnsError::malformed("a name uses a reserved label type"));
        }

        offset += 1;
        let length = usize::from(marker);

        if offset + length > packet.len() {
            return Err(DnsError::malformed(
                "a label runs past the end of the reply",
            ));
        }

        labels.push(String::from_utf8_lossy(&packet[offset..offset + length]).into_owned());
        offset += length;
    }

    Ok((labels.join(".").to_lowercase(), after.unwrap_or(offset + 1)))
}

fn expect_length(record_type: RecordType, actual: usize, expected: usize) -> Result<()> {
    if actual == expected {
        return Ok(());
    }

    Err(DnsError::malformed(&format!(
        "a {record_type} record is {actual} bytes, expected {expected}"
    )))
}

fn read_u16(packet: &[u8], offset: usize) -> Result<u16> {
    packet
        .get(offset..offset + 2)
        .map(|slice| u16::from_be_bytes([slice[0], slice[1]]))
        .ok_or_else(|| DnsError::malformed("reply ends where a 16-bit field was expected"))
}

fn read_u32(packet: &[u8], offset: usize) -> Result<u32> {
    packet
        .get(offset..offset + 4)
        .map(|slice| u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
        .ok_or_else(|| DnsError::malformed("reply ends where a 32-bit field was expected"))
}
