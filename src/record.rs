//! Normalized resource records (SPEC.md §5).
//!
//! Every record carries a [`Record::value`] — a canonical single-line
//! presentation built from the parsed fields, never copied from the wire. It is
//! what makes comparison, deduplication, propagation diffing and log output
//! identical across record types and across languages.

use std::fmt;

use crate::types::RecordType;

/// One resource record.
///
/// A `Record` is an enum rather than a trait object: the ten types are fixed by
/// the specification, so callers can match exhaustively and the compiler can
/// check they did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Record {
    /// An IPv4 address record.
    A(ARecord),
    /// An IPv6 address record.
    Aaaa(AaaaRecord),
    /// An alias record.
    Cname(TargetRecord),
    /// An authoritative nameserver.
    Ns(TargetRecord),
    /// A reverse mapping.
    Ptr(TargetRecord),
    /// A mail exchanger.
    Mx(MxRecord),
    /// Free-form text.
    Txt(TxtRecord),
    /// A zone's start-of-authority parameters.
    Soa(SoaRecord),
    /// A service location.
    Srv(SrvRecord),
    /// A certification authority authorization.
    Caa(CaaRecord),
}

/// The fields every record shares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// The owner name, lowercased and without a trailing dot.
    pub name: String,
    /// Seconds, as received. `None` only when genuinely unavailable.
    pub ttl: Option<u32>,
}

impl Header {
    /// Builds a header.
    pub fn new(name: impl Into<String>, ttl: Option<u32>) -> Self {
        Self {
            name: name.into(),
            ttl,
        }
    }
}

/// An IPv4 address record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ARecord {
    /// The owner name and TTL.
    pub header: Header,
    /// Dotted-quad text.
    pub address: String,
}

/// An IPv6 address record, in RFC 5952 canonical text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AaaaRecord {
    /// The owner name and TTL.
    pub header: Header,
    /// RFC 5952 canonical text.
    pub address: String,
}

/// CNAME, NS and PTR differ only in what their single target means.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetRecord {
    /// The owner name and TTL.
    pub header: Header,
    /// The name this record points at. Empty means the root.
    pub target: String,
}

/// A mail exchanger and its priority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MxRecord {
    /// The owner name and TTL.
    pub header: Header,
    /// Lower is tried first.
    pub priority: u16,
    /// The exchanger's name. Empty is the RFC 7505 null MX.
    pub target: String,
}

impl MxRecord {
    /// True for the RFC 7505 "this domain accepts no mail" record.
    pub fn is_null_mx(&self) -> bool {
        self.priority == 0 && self.target.is_empty()
    }
}

/// Free-form text, as SPF, DKIM and DMARC all use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxtRecord {
    /// The owner name and TTL.
    pub header: Header,
    /// The character-strings the record was split into on the wire.
    pub chunks: Vec<String>,
}

impl TxtRecord {
    /// The character-strings joined with no separator.
    ///
    /// A TXT record longer than 255 bytes is split on the wire, and SPF, DKIM and
    /// DMARC all expect the pieces glued back together without a delimiter.
    pub fn text(&self) -> String {
        self.chunks.concat()
    }
}

/// A zone's start-of-authority parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoaRecord {
    /// The owner name and TTL.
    pub header: Header,
    /// The primary nameserver.
    pub mname: String,
    /// The zone contact, kept in DNS form rather than as an email address.
    pub rname: String,
    /// The zone's version.
    pub serial: u32,
    /// Seconds before a secondary re-checks.
    pub refresh: u32,
    /// Seconds before a secondary retries a failed check.
    pub retry: u32,
    /// Seconds before a secondary stops answering.
    pub expire: u32,
    /// Negative-caching TTL.
    pub minimum: u32,
}

/// A service location.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SrvRecord {
    /// The owner name and TTL.
    pub header: Header,
    /// Lower is tried first.
    pub priority: u16,
    /// Relative share of traffic among equal priorities.
    pub weight: u16,
    /// The port the service listens on.
    pub port: u16,
    /// The host offering the service.
    pub target: String,
}

/// A constraint on which certificate authorities may issue for a name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaaRecord {
    /// The owner name and TTL.
    pub header: Header,
    /// Bit 7 is the "critical" flag.
    pub flags: u8,
    /// The property name, lowercased: issue, issuewild, iodef.
    pub tag: String,
    /// The property value. Named apart from [`Record::value`] so it does not
    /// collide with the presentation string every record carries; in JSON it is
    /// serialized under `caa_value`.
    pub caa_value: String,
}

impl CaaRecord {
    /// The RFC 8659 critical bit.
    pub fn is_critical(&self) -> bool {
        self.flags & 128 != 0
    }
}

impl Record {
    /// This record's type.
    pub fn record_type(&self) -> RecordType {
        match self {
            Self::A(_) => RecordType::A,
            Self::Aaaa(_) => RecordType::Aaaa,
            Self::Cname(_) => RecordType::Cname,
            Self::Ns(_) => RecordType::Ns,
            Self::Ptr(_) => RecordType::Ptr,
            Self::Mx(_) => RecordType::Mx,
            Self::Txt(_) => RecordType::Txt,
            Self::Soa(_) => RecordType::Soa,
            Self::Srv(_) => RecordType::Srv,
            Self::Caa(_) => RecordType::Caa,
        }
    }

    /// The owner name and TTL.
    pub fn header(&self) -> &Header {
        match self {
            Self::A(record) => &record.header,
            Self::Aaaa(record) => &record.header,
            Self::Cname(record) | Self::Ns(record) | Self::Ptr(record) => &record.header,
            Self::Mx(record) => &record.header,
            Self::Txt(record) => &record.header,
            Self::Soa(record) => &record.header,
            Self::Srv(record) => &record.header,
            Self::Caa(record) => &record.header,
        }
    }

    /// The owner name, lowercased and without a trailing dot.
    pub fn name(&self) -> &str {
        &self.header().name
    }

    /// The TTL in seconds, as received.
    pub fn ttl(&self) -> Option<u32> {
        self.header().ttl
    }

    /// The canonical single-line presentation of this record.
    pub fn value(&self) -> String {
        match self {
            Self::A(record) => record.address.clone(),
            Self::Aaaa(record) => record.address.clone(),
            Self::Cname(record) | Self::Ns(record) | Self::Ptr(record) => record.target.clone(),
            Self::Mx(record) => {
                // RFC 7505 null MX: an empty target is the root, written as a bare dot.
                let target = if record.target.is_empty() {
                    "."
                } else {
                    &record.target
                };

                format!("{} {}", record.priority, target)
            }
            Self::Txt(record) => record.text(),
            Self::Soa(record) => format!(
                "{} {} {} {} {} {} {}",
                record.mname,
                record.rname,
                record.serial,
                record.refresh,
                record.retry,
                record.expire,
                record.minimum
            ),
            Self::Srv(record) => format!(
                "{} {} {} {}",
                record.priority, record.weight, record.port, record.target
            ),
            Self::Caa(record) => {
                let escaped = record.caa_value.replace('\\', "\\\\").replace('"', "\\\"");

                format!("{} {} \"{}\"", record.flags, record.tag, escaped)
            }
        }
    }

    /// The record as a JSON object, in the shape SPEC.md §5 specifies.
    ///
    /// The crate has no serde dependency, so this builds the JSON text directly.
    /// Field order matches the specification's examples.
    pub fn to_json(&self) -> String {
        let mut fields = vec![
            (
                "type".to_string(),
                JsonValue::Str(self.record_type().as_str().to_string()),
            ),
            ("name".to_string(), JsonValue::Str(self.name().to_string())),
            (
                "ttl".to_string(),
                self.ttl()
                    .map_or(JsonValue::Null, |ttl| JsonValue::Number(u64::from(ttl))),
            ),
            ("value".to_string(), JsonValue::Str(self.value())),
        ];

        fields.extend(self.type_fields());

        JsonValue::Object(fields).to_string()
    }

    /// The per-type fields of SPEC.md §5.2–§5.8.
    fn type_fields(&self) -> Vec<(String, JsonValue)> {
        let text = |value: &str| JsonValue::Str(value.to_string());
        let number = |value: u64| JsonValue::Number(value);

        match self {
            Self::A(record) => vec![("address".into(), text(&record.address))],
            Self::Aaaa(record) => vec![("address".into(), text(&record.address))],
            Self::Cname(record) | Self::Ns(record) | Self::Ptr(record) => {
                vec![("target".into(), text(&record.target))]
            }
            Self::Mx(record) => vec![
                ("priority".into(), number(u64::from(record.priority))),
                ("target".into(), text(&record.target)),
            ],
            Self::Txt(record) => vec![
                ("text".into(), text(&record.text())),
                (
                    "chunks".into(),
                    JsonValue::Array(record.chunks.iter().map(|chunk| text(chunk)).collect()),
                ),
            ],
            Self::Soa(record) => vec![
                ("mname".into(), text(&record.mname)),
                ("rname".into(), text(&record.rname)),
                ("serial".into(), number(u64::from(record.serial))),
                ("refresh".into(), number(u64::from(record.refresh))),
                ("retry".into(), number(u64::from(record.retry))),
                ("expire".into(), number(u64::from(record.expire))),
                ("minimum".into(), number(u64::from(record.minimum))),
            ],
            Self::Srv(record) => vec![
                ("priority".into(), number(u64::from(record.priority))),
                ("weight".into(), number(u64::from(record.weight))),
                ("port".into(), number(u64::from(record.port))),
                ("target".into(), text(&record.target)),
            ],
            Self::Caa(record) => vec![
                ("flags".into(), number(u64::from(record.flags))),
                ("tag".into(), text(&record.tag)),
                ("caa_value".into(), text(&record.caa_value)),
            ],
        }
    }
}

impl fmt::Display for Record {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.value())
    }
}

/// A minimal JSON writer.
///
/// The crate has no dependencies, and serialization is a small enough job that
/// pulling in serde to do it would cost every downstream build more than it
/// saves here.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum JsonValue {
    Null,
    Number(u64),
    Str(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

impl fmt::Display for JsonValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => formatter.write_str("null"),
            Self::Number(value) => write!(formatter, "{value}"),
            Self::Str(value) => write!(formatter, "\"{}\"", escape_json(value)),
            Self::Array(items) => {
                formatter.write_str("[")?;

                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        formatter.write_str(",")?;
                    }

                    write!(formatter, "{item}")?;
                }

                formatter.write_str("]")
            }
            Self::Object(fields) => {
                formatter.write_str("{")?;

                for (index, (key, value)) in fields.iter().enumerate() {
                    if index > 0 {
                        formatter.write_str(",")?;
                    }

                    write!(formatter, "\"{}\":{}", escape_json(key), value)?;
                }

                formatter.write_str("}")
            }
        }
    }
}

fn escape_json(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());

    for character in value.chars() {
        match character {
            '"' => escaped.push_str("\\\""),
            '\\' => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            control if control < '\u{20}' => {
                escaped.push_str(&format!("\\u{:04x}", control as u32));
            }
            other => escaped.push(other),
        }
    }

    escaped
}
