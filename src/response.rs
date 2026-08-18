//! Query, response and reverse-lookup result types (SPEC.md §4, §3.5).

use std::collections::BTreeMap;

use crate::record::Record;
use crate::types::{RecordType, Status};

/// What was asked.
///
/// Both [`Query::record_type`] and [`Query::types`] are carried: the singular is
/// what callers reach for in the single-type case, the plural is what code that
/// must handle any query can rely on unconditionally.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    /// The normalized name.
    pub name: String,
    /// Every requested type, in the order requested.
    pub types: Vec<RecordType>,
}

impl Query {
    /// Builds a query.
    pub fn new(name: impl Into<String>, types: Vec<RecordType>) -> Self {
        Self {
            name: name.into(),
            types,
        }
    }

    /// The single requested type, or `None` when several were requested.
    pub fn record_type(&self) -> Option<RecordType> {
        if self.types.len() == 1 {
            self.types.first().copied()
        } else {
            None
        }
    }
}

/// The result of a lookup.
///
/// [`Response::records`] is always a flat list, whatever was queried, so one shape
/// describes every response. [`Response::by_type`] produces the grouped view when
/// a caller wants it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// What was asked.
    pub query: Query,
    /// Always `NOERROR` for a returned response; other statuses arrive as errors.
    pub status: Status,
    /// The ANSWER section, normalized.
    pub records: Vec<Record>,
    /// The address actually queried.
    pub resolver: String,
    /// Wall-clock time for the whole operation.
    pub duration_ms: u64,
}

impl Response {
    /// Records grouped by type name.
    ///
    /// Every requested type is present, with an empty list when nothing was found
    /// — callers should not have to guess whether a missing key means "not asked"
    /// or "not found".
    pub fn by_type(&self) -> BTreeMap<RecordType, Vec<&Record>> {
        let mut grouped: BTreeMap<RecordType, Vec<&Record>> = self
            .query
            .types
            .iter()
            .map(|record_type| (*record_type, Vec::new()))
            .collect();

        for record in &self.records {
            // A CNAME can appear in the answer to an A query, so a record's type
            // is not necessarily one that was asked for.
            grouped
                .entry(record.record_type())
                .or_default()
                .push(record);
        }

        grouped
    }

    /// The records of one type.
    pub fn of_type(&self, record_type: RecordType) -> Vec<&Record> {
        self.records
            .iter()
            .filter(|record| record.record_type() == record_type)
            .collect()
    }

    /// The first record, or `None` when there are none.
    pub fn first(&self) -> Option<&Record> {
        self.records.first()
    }

    /// The presentation string of every record, in order.
    pub fn values(&self) -> Vec<String> {
        self.records.iter().map(Record::value).collect()
    }

    /// Whether the response carries no records.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// How many records the response carries.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// The response as JSON, in the shape SPEC.md §4.1 specifies.
    pub fn to_json(&self) -> String {
        let types: Vec<String> = self
            .query
            .types
            .iter()
            .map(|one| format!("\"{}\"", one.as_str()))
            .collect();

        let record_type = self
            .query
            .record_type()
            .map_or_else(|| "null".to_string(), |one| format!("\"{}\"", one.as_str()));

        let records: Vec<String> = self.records.iter().map(Record::to_json).collect();

        format!(
            "{{\"query\":{{\"name\":\"{}\",\"type\":{},\"types\":[{}]}},\
             \"status\":\"{}\",\"records\":[{}],\"resolver\":\"{}\",\"duration_ms\":{}}}",
            self.query.name,
            record_type,
            types.join(","),
            self.status.as_str(),
            records.join(","),
            self.resolver,
            self.duration_ms
        )
    }
}

impl<'a> IntoIterator for &'a Response {
    type Item = &'a Record;
    type IntoIter = std::slice::Iter<'a, Record>;

    fn into_iter(self) -> Self::IntoIter {
        self.records.iter()
    }
}

/// The result of a reverse lookup.
///
/// An address with no PTR record is a normal answer, not a failure:
/// [`ReverseResult::hostname`] is `None` and [`ReverseResult::hostnames`] is
/// empty. Most of the internet has no reverse mapping, and returning an error for
/// that would make the method unusable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReverseResult {
    /// The address in canonical text.
    pub ip: String,
    /// Every PTR target, sorted ascending.
    pub hostnames: Vec<String>,
    /// The smallest TTL among the PTR records.
    pub ttl: Option<u32>,
    /// The underlying response, for callers that want the records themselves.
    pub response: Response,
}

impl ReverseResult {
    /// The first hostname, or `None` when the address has no PTR record.
    pub fn hostname(&self) -> Option<&str> {
        self.hostnames.first().map(String::as_str)
    }

    /// Whether the address has any reverse mapping.
    pub fn found(&self) -> bool {
        !self.hostnames.is_empty()
    }
}
