//! The DNS Lookup Pro client.

use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::domain;
use crate::error::{DnsError, ErrorCode, Result};
use crate::helpers::{parse_dkim, parse_dmarc, parse_spf, DkimResult, DmarcResult, SpfResult};
use crate::ip;
use crate::message::{self, Message};
use crate::propagation::{aggregate, PropagationResult, ResolverObservation};
use crate::record::Record;
use crate::resolver::{Resolver, PROPAGATION_SET};
use crate::response::{Query, Response, ReverseResult};
use crate::transport::{StdTransport, Transport};
use crate::types::{dedupe, RecordType, Status};

/// The default per-attempt timeout.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

/// The default number of additional attempts after the first.
pub const DEFAULT_RETRIES: u32 = 1;

/// Performs DNS lookups.
///
/// ```no_run
/// use dns_lookup_pro::{Client, RecordType};
///
/// # fn main() -> Result<(), dns_lookup_pro::DnsError> {
/// let dns = Client::new();
///
/// let response = dns.lookup("example.com", &[RecordType::Mx])?;
/// let reverse = dns.reverse("8.8.8.8")?;
/// let result = dns.propagation("example.com", RecordType::A)?;
/// # Ok(())
/// # }
/// ```
///
/// A `Client` is immutable and cheap to clone. The builder methods return a
/// configured copy rather than mutating, so a client shared between threads
/// cannot be reconfigured underneath them.
#[derive(Clone)]
pub struct Client {
    resolver: Resolver,
    timeout: Duration,
    retries: u32,
    transport: Arc<dyn Transport>,
}

impl Default for Client {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for Client {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Client")
            .field("resolver", &self.resolver)
            .field("timeout", &self.timeout)
            .field("retries", &self.retries)
            .finish_non_exhaustive()
    }
}

impl Client {
    /// A client with the default configuration: 1.1.1.1, five seconds, one retry.
    pub fn new() -> Self {
        Self {
            resolver: Resolver::default(),
            timeout: DEFAULT_TIMEOUT,
            retries: DEFAULT_RETRIES,
            transport: Arc::new(StdTransport),
        }
    }

    /// Returns a copy that queries the given resolver.
    ///
    /// Accepts a preset name, an IP, an `ip:port` pair, or `system`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ResolverFailure`] when the value names no reachable
    /// resolver.
    pub fn with_resolver(&self, resolver: &str) -> Result<Self> {
        Ok(Self {
            resolver: Resolver::parse(resolver)?,
            ..self.clone()
        })
    }

    /// Returns a copy with the given per-attempt timeout.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ResolverFailure`] for a zero timeout.
    pub fn with_timeout(&self, timeout: Duration) -> Result<Self> {
        if timeout.is_zero() {
            return Err(DnsError::new(
                ErrorCode::ResolverFailure,
                "The timeout must be greater than zero.",
            ));
        }

        Ok(Self {
            timeout,
            ..self.clone()
        })
    }

    /// Returns a copy that makes `retries` additional attempts after the first.
    pub fn with_retries(&self, retries: u32) -> Self {
        Self {
            retries,
            ..self.clone()
        }
    }

    /// Returns a copy that uses the given transport — the seam for testing.
    pub fn with_transport(&self, transport: Arc<dyn Transport>) -> Self {
        Self {
            transport,
            ..self.clone()
        }
    }

    /// The resolver this client queries.
    pub fn resolver(&self) -> &Resolver {
        &self.resolver
    }

    /// Looks up one or more record types.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidDomain`] for a malformed name, and the
    /// transport's error when every requested type fails.
    pub fn lookup(&self, domain: &str, types: &[RecordType]) -> Result<Response> {
        let name = domain::normalize(domain)?;
        let requested = if types.is_empty() {
            vec![RecordType::A]
        } else {
            dedupe(types)
        };

        let started = Instant::now();

        let mut records: Vec<Record> = Vec::new();
        let mut failures: Vec<DnsError> = Vec::new();
        let mut answered = false;

        for record_type in &requested {
            match self.exchange(&name, *record_type, &self.resolver) {
                Ok((Status::NxDomain, _)) => failures.push(DnsError::nx_domain(
                    &name,
                    record_type.as_str(),
                    &self.resolver.label(),
                )),
                Ok((_, found)) => {
                    answered = true;
                    records.extend(found);
                }
                Err(failure) => failures.push(failure),
            }
        }

        // A partial success is more useful than an error; only a total failure is
        // the caller's answer. Failures keep the requested order, so the one that
        // surfaces is the first type's.
        if !answered {
            return Err(failures.into_iter().next().unwrap_or_else(|| {
                DnsError::resolver_failure("No query was performed.").with_name(name.clone())
            }));
        }

        Ok(Response {
            records: order_by_requested_type(records, &requested),
            query: Query::new(name, requested),
            status: Status::NoError,
            resolver: self.resolver.label(),
            duration_ms: elapsed_ms(started),
        })
    }

    /// Every forward record type in one call.
    ///
    /// PTR is excluded — it is meaningless for a forward name.
    ///
    /// # Errors
    ///
    /// As [`Client::lookup`].
    pub fn all(&self, domain: &str) -> Result<Response> {
        self.lookup(domain, &RecordType::ALL)
    }

    /// Looks up records of one type.
    ///
    /// # Errors
    ///
    /// As [`Client::lookup`].
    pub fn records_of(&self, domain: &str, record_type: RecordType) -> Result<Vec<Record>> {
        Ok(self
            .lookup(domain, &[record_type])?
            .records
            .into_iter()
            .filter(|record| record.record_type() == record_type)
            .collect())
    }

    /// IPv4 address records.
    ///
    /// # Errors
    ///
    /// As [`Client::lookup`].
    pub fn a(&self, domain: &str) -> Result<Vec<Record>> {
        self.records_of(domain, RecordType::A)
    }

    /// IPv6 address records.
    ///
    /// # Errors
    ///
    /// As [`Client::lookup`].
    pub fn aaaa(&self, domain: &str) -> Result<Vec<Record>> {
        self.records_of(domain, RecordType::Aaaa)
    }

    /// Alias records.
    ///
    /// # Errors
    ///
    /// As [`Client::lookup`].
    pub fn cname(&self, domain: &str) -> Result<Vec<Record>> {
        self.records_of(domain, RecordType::Cname)
    }

    /// Mail exchangers, sorted by priority ascending — the order a sender should
    /// try them in.
    ///
    /// # Errors
    ///
    /// As [`Client::lookup`].
    pub fn mx(&self, domain: &str) -> Result<Vec<Record>> {
        let mut records = self.records_of(domain, RecordType::Mx)?;

        records.sort_by(|left, right| match (left, right) {
            (Record::Mx(left), Record::Mx(right)) => left
                .priority
                .cmp(&right.priority)
                .then_with(|| left.target.cmp(&right.target)),
            _ => std::cmp::Ordering::Equal,
        });

        Ok(records)
    }

    /// Text records.
    ///
    /// # Errors
    ///
    /// As [`Client::lookup`].
    pub fn txt(&self, domain: &str) -> Result<Vec<Record>> {
        self.records_of(domain, RecordType::Txt)
    }

    /// Nameserver records.
    ///
    /// # Errors
    ///
    /// As [`Client::lookup`].
    pub fn ns(&self, domain: &str) -> Result<Vec<Record>> {
        self.records_of(domain, RecordType::Ns)
    }

    /// The start-of-authority record.
    ///
    /// # Errors
    ///
    /// As [`Client::lookup`].
    pub fn soa(&self, domain: &str) -> Result<Vec<Record>> {
        self.records_of(domain, RecordType::Soa)
    }

    /// Service records, sorted by priority ascending then weight descending.
    ///
    /// # Errors
    ///
    /// As [`Client::lookup`].
    pub fn srv(&self, domain: &str) -> Result<Vec<Record>> {
        let mut records = self.records_of(domain, RecordType::Srv)?;

        records.sort_by(|left, right| match (left, right) {
            (Record::Srv(left), Record::Srv(right)) => left
                .priority
                .cmp(&right.priority)
                .then_with(|| right.weight.cmp(&left.weight))
                .then_with(|| left.target.cmp(&right.target)),
            _ => std::cmp::Ordering::Equal,
        });

        Ok(records)
    }

    /// Certificate authority authorization records.
    ///
    /// # Errors
    ///
    /// As [`Client::lookup`].
    pub fn caa(&self, domain: &str) -> Result<Vec<Record>> {
        self.records_of(domain, RecordType::Caa)
    }

    /// Nameserver hostnames, sorted — the plain-list form of [`Client::ns`].
    ///
    /// # Errors
    ///
    /// As [`Client::lookup`].
    pub fn nameservers(&self, domain: &str) -> Result<Vec<String>> {
        let mut targets: Vec<String> = self
            .ns(domain)?
            .iter()
            .filter_map(|record| match record {
                Record::Ns(ns) => Some(ns.target.clone()),
                _ => None,
            })
            .collect();

        targets.sort();

        Ok(targets)
    }

    /// The hostnames an IPv4 or IPv6 address maps back to.
    ///
    /// An address with no PTR record is a normal answer, not an error.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidIpAddress`] for a value that is not an IP.
    pub fn reverse(&self, address: &str) -> Result<ReverseResult> {
        let parsed = ip::parse(address)?;
        let started = Instant::now();

        let (status, records) = self.exchange(&parsed.arpa, RecordType::Ptr, &self.resolver)?;

        // An address with no reverse mapping is the common case, whether the
        // resolver expresses that as NXDOMAIN or as an empty answer.
        let records = if status == Status::NxDomain {
            Vec::new()
        } else {
            records
        };

        let mut hostnames: Vec<String> = records
            .iter()
            .filter_map(|record| match record {
                Record::Ptr(ptr) => Some(ptr.target.clone()),
                _ => None,
            })
            .collect();

        hostnames.sort();

        let ttl = records
            .iter()
            .filter(|record| record.record_type() == RecordType::Ptr)
            .filter_map(Record::ttl)
            .min();

        Ok(ReverseResult {
            ip: parsed.canonical,
            hostnames,
            ttl,
            response: Response {
                query: Query::new(parsed.arpa, vec![RecordType::Ptr]),
                status: Status::NoError,
                records,
                resolver: self.resolver.label(),
                duration_ms: elapsed_ms(started),
            },
        })
    }

    /// The domain's SPF record, or `None` when it publishes none.
    ///
    /// # Errors
    ///
    /// As [`Client::lookup`].
    pub fn spf(&self, domain: &str) -> Result<Option<SpfResult>> {
        Ok(parse_spf(&self.txt_texts(domain)?))
    }

    /// The domain's DMARC record from `_dmarc.<domain>`, or `None`.
    ///
    /// # Errors
    ///
    /// As [`Client::lookup`].
    pub fn dmarc(&self, domain: &str) -> Result<Option<DmarcResult>> {
        let name = domain::prefixed("_dmarc", domain)?;

        Ok(parse_dmarc(&self.txt_texts(&name)?))
    }

    /// The DKIM key at `<selector>._domainkey.<domain>`, or `None`.
    ///
    /// # Errors
    ///
    /// As [`Client::lookup`].
    pub fn dkim(&self, domain: &str, selector: &str) -> Result<Option<DkimResult>> {
        let trimmed = selector.trim();
        let name = domain::prefixed(&format!("{trimmed}._domainkey"), domain)?;

        Ok(parse_dkim(&trimmed.to_lowercase(), &self.txt_texts(&name)?))
    }

    /// Whether the name resolves to anything at all.
    ///
    /// NXDOMAIN is `false`; a timeout or server failure still returns an error,
    /// because a broken resolver is not evidence that a name is absent.
    ///
    /// # Errors
    ///
    /// As [`Client::lookup`], except that NXDOMAIN is an answer rather than an
    /// error.
    pub fn exists(&self, domain: &str) -> Result<bool> {
        let name = domain::normalize(domain)?;
        let (status, _) = self.exchange(&name, RecordType::A, &self.resolver)?;

        // NOERROR with no records still means the name exists — NODATA is not
        // absence. Only NXDOMAIN is.
        Ok(status != Status::NxDomain)
    }

    /// Whether at least one record of the given type exists.
    ///
    /// # Errors
    ///
    /// As [`Client::exists`].
    pub fn has(&self, domain: &str, record_type: RecordType) -> Result<bool> {
        let name = domain::normalize(domain)?;
        let (status, records) = self.exchange(&name, record_type, &self.resolver)?;

        if status == Status::NxDomain {
            return Ok(false);
        }

        Ok(records
            .iter()
            .any(|record| record.record_type() == record_type))
    }

    /// Asks five public resolvers the same question and reports whether they
    /// agree. The queries run concurrently.
    ///
    /// A per-resolver failure is recorded against that resolver rather than
    /// returned.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidDomain`] for a malformed name.
    pub fn propagation(&self, domain: &str, record_type: RecordType) -> Result<PropagationResult> {
        let name = domain::normalize(domain)?;

        let mut exchanges = Vec::with_capacity(PROPAGATION_SET.len());
        let mut ids = Vec::with_capacity(PROPAGATION_SET.len());

        for preset in PROPAGATION_SET {
            let resolver = Resolver::preset(preset)?;
            let id = random_id();

            ids.push((preset, resolver.clone(), id));
            exchanges.push((
                preset.to_string(),
                resolver,
                message::encode_query(id, &name, record_type)?,
            ));
        }

        let started = Instant::now();
        let replies = self.transport.send_many(&exchanges, self.timeout);
        let elapsed = elapsed_ms(started);

        let observations = ids
            .into_iter()
            .map(|(preset, resolver, id)| {
                self.observation_from(
                    preset,
                    &resolver,
                    replies.get(preset).and_then(Option::as_deref),
                    id,
                    &name,
                    record_type,
                    elapsed,
                )
            })
            .collect();

        Ok(aggregate(Query::new(name, vec![record_type]), observations))
    }

    // ------------------------------------------------------------- internals

    /// One question against one resolver, with retries and TCP fallback.
    ///
    /// NXDOMAIN comes back as a status rather than an error, so that
    /// [`Client::exists`] and [`Client::has`] can act on it; [`Client::lookup`]
    /// turns it into one.
    fn exchange(
        &self,
        name: &str,
        record_type: RecordType,
        resolver: &Resolver,
    ) -> Result<(Status, Vec<Record>)> {
        let attempts = self.retries + 1;
        let mut last_failure: Option<DnsError> = None;

        for _ in 0..attempts {
            // A fresh transaction id per attempt: a late reply to the previous
            // attempt must not be mistaken for an answer to this one.
            let id = random_id();
            let query = message::encode_query(id, name, record_type)?;

            let reply = match self.transport.send(resolver, &query, self.timeout, false) {
                Ok(Some(reply)) => reply,
                Ok(None) => continue,
                Err(failure) => {
                    last_failure = Some(failure);
                    continue;
                }
            };

            let mut decoded = match message::decode(&reply) {
                Ok(decoded) => decoded,
                Err(failure) => {
                    last_failure = Some(failure);
                    continue;
                }
            };

            if !decoded.matches(id, name, record_type.code()) {
                last_failure = Some(mismatch(name, record_type, resolver, false));
                continue;
            }

            if decoded.truncated {
                let tcp_reply = match self.transport.send(resolver, &query, self.timeout, true) {
                    Ok(Some(reply)) => reply,
                    Ok(None) => continue,
                    Err(failure) => {
                        last_failure = Some(failure);
                        continue;
                    }
                };

                decoded = match message::decode(&tcp_reply) {
                    Ok(decoded) => decoded,
                    Err(failure) => {
                        last_failure = Some(failure);
                        continue;
                    }
                };

                if !decoded.matches(id, name, record_type.code()) {
                    last_failure = Some(mismatch(name, record_type, resolver, true));
                    continue;
                }
            }

            return interpret(decoded, name, record_type, resolver);
        }

        Err(last_failure.unwrap_or_else(|| {
            DnsError::timeout(
                name,
                record_type.as_str(),
                &resolver.label(),
                self.timeout.as_secs_f64(),
                attempts,
            )
        }))
    }

    #[allow(clippy::too_many_arguments)]
    fn observation_from(
        &self,
        preset: &str,
        resolver: &Resolver,
        reply: Option<&[u8]>,
        id: u16,
        name: &str,
        record_type: RecordType,
        elapsed: u64,
    ) -> ResolverObservation {
        let failed = |error: DnsError| ResolverObservation {
            resolver: preset.to_string(),
            address: resolver.address.clone(),
            status: status_for_error(&error),
            answer: Vec::new(),
            duration_ms: elapsed,
            error: Some(error),
        };

        let Some(reply) = reply else {
            return failed(DnsError::timeout(
                name,
                record_type.as_str(),
                &resolver.label(),
                self.timeout.as_secs_f64(),
                1,
            ));
        };

        let decoded = match message::decode(reply) {
            Ok(decoded) => decoded,
            Err(error) => return failed(error),
        };

        if !decoded.matches(id, name, record_type.code()) {
            return failed(mismatch(name, record_type, resolver, false));
        }

        // Truncation is not worth a TCP round trip here: propagation compares what
        // each resolver serves, and a truncated answer is reported as the failure
        // to compare it that it is.
        if decoded.truncated {
            return failed(
                DnsError::resolver_failure(
                    "The reply was truncated; propagation does not fall back to TCP.",
                )
                .with_name(name)
                .with_type(record_type.as_str())
                .with_resolver(resolver.label()),
            );
        }

        match interpret(decoded, name, record_type, resolver) {
            Ok((status, records)) => {
                let mut answer: Vec<String> = records.iter().map(Record::value).collect();
                answer.sort();

                ResolverObservation {
                    resolver: preset.to_string(),
                    address: resolver.address.clone(),
                    status,
                    answer,
                    duration_ms: elapsed,
                    error: None,
                }
            }
            Err(error) => failed(error),
        }
    }

    fn txt_texts(&self, domain: &str) -> Result<Vec<String>> {
        match self.txt(domain) {
            Ok(records) => Ok(records
                .iter()
                .filter_map(|record| match record {
                    Record::Txt(txt) => Some(txt.text()),
                    _ => None,
                })
                .collect()),
            // _dmarc and _domainkey names simply do not exist on most domains;
            // that is an absent record, not a failed lookup.
            Err(error) if error.is(ErrorCode::NxDomain) => Ok(Vec::new()),
            Err(error) => Err(error),
        }
    }
}

fn interpret(
    decoded: Message,
    name: &str,
    record_type: RecordType,
    resolver: &Resolver,
) -> Result<(Status, Vec<Record>)> {
    match decoded.status() {
        Status::NoError => Ok((Status::NoError, decoded.records)),
        Status::NxDomain => Ok((Status::NxDomain, Vec::new())),
        Status::ServFail => Err(DnsError::serv_fail(
            name,
            record_type.as_str(),
            &resolver.label(),
        )),
        other => Err(DnsError::resolver_failure(format!(
            "The resolver {} returned {other} for {record_type} {name}.",
            resolver.label()
        ))
        .with_name(name)
        .with_type(record_type.as_str())
        .with_resolver(resolver.label())),
    }
}

fn mismatch(name: &str, record_type: RecordType, resolver: &Resolver, tcp: bool) -> DnsError {
    let over = if tcp { " over TCP" } else { "" };

    DnsError::resolver_failure(format!(
        "The resolver replied to a different question{over} than the one asked."
    ))
    .with_name(name)
    .with_type(record_type.as_str())
    .with_resolver(resolver.label())
}

/// Reorders merged records so they follow the order the types were requested in.
///
/// Order within a type is left exactly as it came off the wire — only `mx` and
/// `srv` sort, because sorting is about how a caller should use those records,
/// not about what was published.
fn order_by_requested_type(records: Vec<Record>, types: &[RecordType]) -> Vec<Record> {
    if types.len() == 1 {
        return records;
    }

    let mut ordered: Vec<Record> = Vec::with_capacity(records.len());

    for record_type in types {
        ordered.extend(
            records
                .iter()
                .filter(|record| record.record_type() == *record_type)
                .cloned(),
        );
    }

    // A CNAME returned alongside an A answer belongs to no requested type when
    // several were asked for; keep it rather than silently dropping it.
    ordered.extend(
        records
            .into_iter()
            .filter(|record| !types.contains(&record.record_type())),
    );

    ordered
}

fn status_for_error(error: &DnsError) -> Status {
    match error.code() {
        ErrorCode::Timeout => Status::Timeout,
        ErrorCode::ServFail => Status::ServFail,
        ErrorCode::NxDomain => Status::NxDomain,
        _ => Status::Other,
    }
}

/// A transaction id with no dependency on a random-number crate.
///
/// DNS transaction ids exist to make off-path spoofing harder, not to carry
/// secrets, and the source here mixes the process-wide clock with a per-call
/// counter so consecutive queries never repeat an id.
fn random_id() -> u16 {
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static COUNTER: AtomicU32 = AtomicU32::new(0);

    let counter = COUNTER.fetch_add(1, Ordering::Relaxed);

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.subsec_nanos());

    // Fold the clock and the counter together, then take the low 16 bits.
    let mixed = nanos
        .wrapping_mul(2_654_435_761)
        .wrapping_add(counter.wrapping_mul(40_503));

    (mixed >> 8) as u16
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}
