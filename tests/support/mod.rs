//! Vector loading and the fakes the offline suite needs.
//!
//! The files under `spec/` are a verbatim copy of the shared contract; if a case
//! looks wrong, it is fixed there and re-vendored, never patched here.

#![allow(dead_code)]

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use dns_lookup_pro::{message, DnsError, RecordType, Resolver, Result, Transport};
use serde_json::Value;

/// Loads one vector file.
pub fn vectors(name: &str) -> Value {
    let path = format!("{}/spec/vectors/{name}.json", env!("CARGO_MANIFEST_DIR"));
    let contents = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("missing specification vectors {path}: {error}"));

    let document: Value = serde_json::from_str(&contents)
        .unwrap_or_else(|error| panic!("{path} does not parse: {error}"));

    assert_eq!(
        document["version"], 1,
        "{path} is not a version 1 vector file"
    );

    document
}

/// How a canned reply's transaction id is aligned with the query it answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdMode {
    /// Rewrite the id to match — the usual case, since the client randomizes it.
    Match,
    /// Rewrite it to something deterministically wrong.
    Corrupt,
    /// Leave the fixture's id alone.
    Leave,
}

/// A query the fake transport received.
#[derive(Debug, Clone)]
pub struct Sent {
    pub resolver: Resolver,
    pub query: Vec<u8>,
    pub tcp: bool,
}

/// Builds a reply from the query bytes, for tests that need to answer
/// dynamically rather than from a fixed queue.
type Responder = Box<dyn Fn(&[u8]) -> Vec<u8> + Send + Sync>;

/// Replays canned replies instead of touching the network.
pub struct FakeTransport {
    state: Mutex<State>,
    responder: Option<Responder>,
    by_preset: Option<HashMap<String, Option<Vec<u8>>>>,
    id: IdMode,
}

struct State {
    queue: Vec<Option<Vec<u8>>>,
    sent: Vec<Sent>,
}

impl FakeTransport {
    /// Replies consumed in order; `None` stands for a timeout.
    pub fn queued(replies: Vec<Option<Vec<u8>>>) -> Self {
        Self {
            state: Mutex::new(State {
                queue: replies,
                sent: Vec::new(),
            }),
            responder: None,
            by_preset: None,
            id: IdMode::Match,
        }
    }

    /// A responder that builds a reply from the query it receives.
    pub fn responding(responder: impl Fn(&[u8]) -> Vec<u8> + Send + Sync + 'static) -> Self {
        Self {
            state: Mutex::new(State {
                queue: Vec::new(),
                sent: Vec::new(),
            }),
            responder: Some(Box::new(responder)),
            by_preset: None,
            id: IdMode::Match,
        }
    }

    /// Replies keyed by preset name, for propagation tests.
    pub fn per_preset(by_preset: HashMap<String, Option<Vec<u8>>>) -> Self {
        Self {
            state: Mutex::new(State {
                queue: Vec::new(),
                sent: Vec::new(),
            }),
            responder: None,
            by_preset: Some(by_preset),
            id: IdMode::Match,
        }
    }

    #[must_use]
    pub fn with_id(mut self, id: IdMode) -> Self {
        self.id = id;
        self
    }

    pub fn sent(&self) -> Vec<Sent> {
        self.state
            .lock()
            .expect("the fake transport is poisoned")
            .sent
            .clone()
    }

    pub fn sent_count(&self) -> usize {
        self.state
            .lock()
            .expect("the fake transport is poisoned")
            .sent
            .len()
    }

    fn align(&self, reply: Option<Vec<u8>>, query: &[u8]) -> Option<Vec<u8>> {
        let mut reply = reply?;

        if self.id == IdMode::Leave || reply.len() < 2 || query.len() < 2 {
            return Some(reply);
        }

        let mut id = u16::from_be_bytes([query[0], query[1]]);

        // Deterministically wrong, so a test about mismatched ids never passes by
        // luck.
        if self.id == IdMode::Corrupt {
            id ^= 0xFFFF;
        }

        reply[..2].copy_from_slice(&id.to_be_bytes());

        Some(reply)
    }
}

impl Transport for FakeTransport {
    fn send(
        &self,
        resolver: &Resolver,
        query: &[u8],
        _timeout: Duration,
        tcp: bool,
    ) -> Result<Option<Vec<u8>>> {
        let reply = {
            let mut state = self.state.lock().expect("the fake transport is poisoned");

            state.sent.push(Sent {
                resolver: resolver.clone(),
                query: query.to_vec(),
                tcp,
            });

            if let Some(responder) = &self.responder {
                Some(responder(query))
            } else if state.queue.is_empty() {
                return Err(DnsError::new(
                    dns_lookup_pro::ErrorCode::ResolverFailure,
                    "The fake transport ran out of queued replies.",
                ));
            } else {
                state.queue.remove(0)
            }
        };

        Ok(self.align(reply, query))
    }

    fn send_many(
        &self,
        exchanges: &[(String, Resolver, Vec<u8>)],
        _timeout: Duration,
    ) -> HashMap<String, Option<Vec<u8>>> {
        let mut replies = HashMap::new();

        for (key, resolver, query) in exchanges {
            let reply = {
                let mut state = self.state.lock().expect("the fake transport is poisoned");

                state.sent.push(Sent {
                    resolver: resolver.clone(),
                    query: query.clone(),
                    tcp: false,
                });

                if let Some(by_preset) = &self.by_preset {
                    by_preset.get(key).cloned().flatten()
                } else if let Some(responder) = &self.responder {
                    Some(responder(query))
                } else if state.queue.is_empty() {
                    None
                } else {
                    state.queue.remove(0)
                }
            };

            replies.insert(key.clone(), self.align(reply, query));
        }

        replies
    }
}

/// Builds a synthetic reply for a case `wire.json` does not cover.
pub fn reply(
    name: &str,
    record_type: RecordType,
    rcode: u8,
    truncated: bool,
    answers: &[Vec<u8>],
) -> Vec<u8> {
    let flags: u16 = 0x8180 | if truncated { 0x0200 } else { 0 } | u16::from(rcode & 0x0F);

    let mut packet = Vec::new();
    packet.extend_from_slice(&0x1234u16.to_be_bytes());
    packet.extend_from_slice(&flags.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    packet.extend_from_slice(&(answers.len() as u16).to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&message::encode_name(name).expect("encodable name"));
    packet.extend_from_slice(&record_type.code().to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());

    for answer in answers {
        packet.extend_from_slice(answer);
    }

    packet
}

/// A responder that answers whatever was asked with the given RCODE.
pub fn echoing(
    rcode: u8,
    answers_by_type: Vec<(RecordType, Vec<Vec<u8>>)>,
) -> impl Fn(&[u8]) -> Vec<u8> + Send + Sync {
    move |query: &[u8]| {
        let question = message::decode(query).expect("the client sent a decodable query");
        let record_type = RecordType::from_code(question.question_type).unwrap_or(RecordType::A);

        let answers = answers_by_type
            .iter()
            .find(|(one, _)| *one == record_type)
            .map(|(_, answers)| answers.clone())
            .unwrap_or_default();

        reply(&question.question_name, record_type, rcode, false, &answers)
    }
}

/// An A record owned by the question name, as a compression pointer.
pub fn a_answer(address: &str, ttl: u32) -> Vec<u8> {
    let parsed = dns_lookup_pro::ip::parse(address).expect("a valid address");

    let mut record = Vec::new();
    record.extend_from_slice(&0xC00Cu16.to_be_bytes());
    record.extend_from_slice(&RecordType::A.code().to_be_bytes());
    record.extend_from_slice(&1u16.to_be_bytes());
    record.extend_from_slice(&ttl.to_be_bytes());
    record.extend_from_slice(&4u16.to_be_bytes());
    record.extend_from_slice(&parsed.bytes);

    record
}

/// A TXT record owned by the question name.
pub fn txt_answer(text: &str, ttl: u32) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut rdata = Vec::new();

    let mut offset = 0;

    loop {
        let end = (offset + 255).min(bytes.len());
        let chunk = &bytes[offset..end];

        rdata.push(chunk.len() as u8);
        rdata.extend_from_slice(chunk);
        offset = end;

        if offset >= bytes.len() {
            break;
        }
    }

    let mut record = Vec::new();
    record.extend_from_slice(&0xC00Cu16.to_be_bytes());
    record.extend_from_slice(&RecordType::Txt.code().to_be_bytes());
    record.extend_from_slice(&1u16.to_be_bytes());
    record.extend_from_slice(&ttl.to_be_bytes());
    record.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    record.extend_from_slice(&rdata);

    record
}

/// Decodes a hex string from a vector.
pub fn from_hex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).expect("valid hex"))
        .collect()
}
