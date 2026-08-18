//! The DNS Lookup Pro SDK Specification v1 conformance suite.
//!
//! Every case in `spec/vectors/` is asserted here, exactly as it is in the PHP,
//! JavaScript, Go, Python, Ruby, Java and .NET implementations.

mod support;

use std::sync::Arc;

use dns_lookup_pro::{
    aggregate, domain, helpers, ip, message, Client, DnsError, ErrorCode, Header, Query, Record,
    RecordType, Resolver, ResolverObservation, Status, PROPAGATION_SET,
};
use serde_json::Value;
use support::{echoing, from_hex, vectors, FakeTransport};

// ------------------------------------------------------------- §2.1 domains

#[test]
fn domain_vectors() {
    for case in vectors("domains")["cases"].as_array().expect("cases") {
        let id = case["id"].as_str().expect("id");
        let input = case["input"].as_str().expect("input");

        if case["valid"] == false {
            let error = domain::normalize(input)
                .unwrap_err_or_panic(&format!("{id}: expected {input:?} to be rejected"));

            assert_eq!(error.code(), ErrorCode::InvalidDomain, "{id}");
            assert!(!domain::is_valid(input), "{id}: is_valid disagrees");

            continue;
        }

        let normalized = domain::normalize(input)
            .unwrap_or_else(|error| panic!("{id}: expected {input:?} to be accepted: {error}"));

        assert_eq!(
            normalized,
            case["normalized"].as_str().expect("normalized"),
            "{id}"
        );
    }
}

// -------------------------------------------------------- §2.2, §3.5 addresses

#[test]
fn ip_vectors() {
    for case in vectors("ip")["cases"].as_array().expect("cases") {
        let id = case["id"].as_str().expect("id");
        let input = case["input"].as_str().expect("input");

        if case["valid"] == false {
            let error = ip::parse(input)
                .unwrap_err_or_panic(&format!("{id}: expected {input:?} to be rejected"));

            assert_eq!(error.code(), ErrorCode::InvalidIpAddress, "{id}");
            assert!(!ip::is_valid(input), "{id}: is_valid disagrees");

            continue;
        }

        let parsed = ip::parse(input)
            .unwrap_or_else(|error| panic!("{id}: expected {input:?} to be accepted: {error}"));

        assert_eq!(
            u64::from(parsed.family),
            case["family"].as_u64().expect("family"),
            "{id} family"
        );
        assert_eq!(
            parsed.canonical,
            case["canonical"].as_str().expect("canonical"),
            "{id} canonical"
        );
        assert_eq!(
            parsed.arpa,
            case["arpa"].as_str().expect("arpa"),
            "{id} arpa"
        );

        // Re-parsing the canonical form must not change it.
        assert_eq!(
            ip::parse(&parsed.canonical)
                .expect("canonical is parseable")
                .canonical,
            parsed.canonical,
            "{id}: canonical form is not idempotent"
        );
    }
}

// -------------------------------------------------------------- §5 wire format

#[test]
fn wire_vectors() {
    let document = vectors("wire");
    let query_id = document["query_id"].as_u64().expect("query_id") as u16;

    for case in document["cases"].as_array().expect("cases") {
        let id = case["id"].as_str().expect("id");
        let packet = from_hex(case["response_hex"].as_str().expect("response_hex"));
        let expect = &case["expect"];

        if expect["malformed"] == true {
            let error = message::decode(&packet)
                .unwrap_err_or_panic(&format!("{id}: expected a malformed packet to be rejected"));

            assert_eq!(error.code(), ErrorCode::ResolverFailure, "{id}");

            continue;
        }

        let decoded = message::decode(&packet)
            .unwrap_or_else(|error| panic!("{id}: expected the packet to decode: {error}"));

        if expect["discard"] == true {
            let record_type = RecordType::parse(case["query"]["type"].as_str().expect("type"))
                .expect("a supported type");

            assert!(
                !decoded.matches(
                    query_id,
                    case["query"]["name"].as_str().expect("name"),
                    record_type.code()
                ),
                "{id}: a reply that does not answer the question must be discarded"
            );

            continue;
        }

        assert_eq!(
            decoded.status().as_str(),
            expect["status"].as_str().expect("status"),
            "{id} status"
        );

        if expect["truncated"] == true {
            assert!(decoded.truncated, "{id}: the TC bit must be reported");

            continue;
        }

        assert!(!decoded.truncated, "{id}: TC must not be set");

        let decoded_json: Vec<Value> = decoded
            .records
            .iter()
            .map(|record| serde_json::from_str(&record.to_json()).expect("record json"))
            .collect();

        assert_eq!(
            Value::Array(decoded_json),
            expect["records"],
            "{id}: decoded records"
        );
    }
}

#[test]
fn wire_ordering_vectors() {
    for case in vectors("wire")["cases"].as_array().expect("cases") {
        let id = case["id"].as_str().expect("id");
        let expect = &case["expect"];
        let name = case["query"]["name"].as_str().expect("name");

        if !["sorted_mx", "sorted_srv", "nameservers", "reverse"]
            .iter()
            .any(|key| expect.get(*key).is_some())
        {
            continue;
        }

        let packet = from_hex(case["response_hex"].as_str().expect("response_hex"));
        let transport = Arc::new(FakeTransport::queued(vec![
            Some(packet.clone()),
            Some(packet),
        ]));
        let dns = Client::new().with_transport(transport);

        if let Some(expected) = expect.get("sorted_mx").and_then(Value::as_array) {
            let records = dns.mx(name).expect("mx");

            for (index, want) in expected.iter().enumerate() {
                let Record::Mx(record) = &records[index] else {
                    panic!("{id}: expected an MX record");
                };

                assert_eq!(
                    u64::from(record.priority),
                    want["priority"].as_u64().expect("priority"),
                    "{id}"
                );
                assert_eq!(
                    record.target,
                    want["target"].as_str().expect("target"),
                    "{id}"
                );
            }
        }

        if let Some(expected) = expect.get("sorted_srv").and_then(Value::as_array) {
            let records = dns.srv(name).expect("srv");

            for (index, want) in expected.iter().enumerate() {
                assert_eq!(
                    records[index].value(),
                    want.as_str().expect("value"),
                    "{id}"
                );
            }
        }

        if let Some(expected) = expect.get("nameservers").and_then(Value::as_array) {
            let nameservers = dns.nameservers(name).expect("nameservers");
            let want: Vec<&str> = expected
                .iter()
                .map(|one| one.as_str().expect("name"))
                .collect();

            assert_eq!(nameservers, want, "{id}");
        }

        if let Some(expected) = expect.get("reverse") {
            // The vector's query name is the ARPA name; reverse() derives it from
            // the address, so feed it the address it belongs to.
            let address = if id == "ptr-ipv4" {
                "8.8.8.8"
            } else {
                "127.0.0.1"
            };
            let result = dns.reverse(address).expect("reverse");

            assert_eq!(
                result.hostname(),
                expected["hostname"].as_str(),
                "{id} hostname"
            );

            let want: Vec<&str> = expected["hostnames"]
                .as_array()
                .expect("hostnames")
                .iter()
                .map(|one| one.as_str().expect("hostname"))
                .collect();

            assert_eq!(result.hostnames, want, "{id} hostnames");
            assert_eq!(
                result.ttl.map(u64::from),
                expected["ttl"].as_u64(),
                "{id} ttl"
            );
        }
    }
}

// ----------------------------------------------------------- §5 record values

#[test]
fn value_vectors() {
    for case in vectors("values")["cases"].as_array().expect("cases") {
        let id = case["id"].as_str().expect("id");
        let record = build_record(&case["type"], &case["fields"]);

        assert_eq!(
            record.value(),
            case["value"].as_str().expect("value"),
            "{id} value"
        );
        assert_eq!(
            record.to_string(),
            case["value"].as_str().expect("value"),
            "{id} display"
        );

        let serialized: Value = serde_json::from_str(&record.to_json()).expect("record json");

        assert_eq!(serialized["value"], case["value"], "{id} serialized value");

        if let Some(text) = case.get("text").and_then(Value::as_str) {
            let Record::Txt(txt) = &record else {
                panic!("{id}: expected a TXT record");
            };

            assert_eq!(txt.text(), text, "{id} joined text");
        }

        for key in case["fields"].as_object().expect("fields").keys() {
            assert!(
                serialized.get(key).is_some(),
                "{id}: {} must serialize {key:?}",
                case["type"]
            );
        }
    }
}

fn build_record(record_type: &Value, fields: &Value) -> Record {
    let header = Header::new("example.com", Some(300));
    let text = |key: &str| fields[key].as_str().unwrap_or_default().to_string();
    let number = |key: &str| fields[key].as_u64().unwrap_or_default();

    match record_type.as_str().expect("type") {
        "A" => Record::A(dns_lookup_pro::ARecord {
            header,
            address: text("address"),
        }),
        "AAAA" => Record::Aaaa(dns_lookup_pro::AaaaRecord {
            header,
            address: text("address"),
        }),
        "CNAME" => Record::Cname(dns_lookup_pro::TargetRecord {
            header,
            target: text("target"),
        }),
        "NS" => Record::Ns(dns_lookup_pro::TargetRecord {
            header,
            target: text("target"),
        }),
        "PTR" => Record::Ptr(dns_lookup_pro::TargetRecord {
            header,
            target: text("target"),
        }),
        "MX" => Record::Mx(dns_lookup_pro::MxRecord {
            header,
            priority: number("priority") as u16,
            target: text("target"),
        }),
        "TXT" => Record::Txt(dns_lookup_pro::TxtRecord {
            header,
            chunks: fields["chunks"]
                .as_array()
                .expect("chunks")
                .iter()
                .map(|chunk| chunk.as_str().unwrap_or_default().to_string())
                .collect(),
        }),
        "SOA" => Record::Soa(dns_lookup_pro::SoaRecord {
            header,
            mname: text("mname"),
            rname: text("rname"),
            serial: number("serial") as u32,
            refresh: number("refresh") as u32,
            retry: number("retry") as u32,
            expire: number("expire") as u32,
            minimum: number("minimum") as u32,
        }),
        "SRV" => Record::Srv(dns_lookup_pro::SrvRecord {
            header,
            priority: number("priority") as u16,
            weight: number("weight") as u16,
            port: number("port") as u16,
            target: text("target"),
        }),
        "CAA" => Record::Caa(dns_lookup_pro::CaaRecord {
            header,
            flags: number("flags") as u8,
            tag: text("tag").to_lowercase(),
            caa_value: text("caa_value"),
        }),
        other => panic!("unhandled record type {other}"),
    }
}

// ------------------------------------------------------ §3.7–3.9 email helpers

#[test]
fn spf_vectors() {
    for case in vectors("helpers")["spf"].as_array().expect("spf") {
        let id = case["id"].as_str().expect("id");
        let texts = strings(&case["txt"]);
        let result = helpers::parse_spf(&texts);

        if case["expect"].is_null() {
            assert!(result.is_none(), "{id}: expected no SPF record");

            continue;
        }

        let result = result.unwrap_or_else(|| panic!("{id}: expected an SPF record"));
        let expect = &case["expect"];

        assert_eq!(
            result.record,
            expect["record"].as_str().expect("record"),
            "{id} record"
        );
        assert_eq!(
            result.mechanisms,
            strings(&expect["mechanisms"]),
            "{id} mechanisms"
        );
        assert_eq!(result.all.as_deref(), expect["all"].as_str(), "{id} all");
        assert_eq!(
            result.count as u64,
            expect["count"].as_u64().expect("count"),
            "{id} count"
        );
    }
}

#[test]
fn dmarc_vectors() {
    for case in vectors("helpers")["dmarc"].as_array().expect("dmarc") {
        let id = case["id"].as_str().expect("id");
        let result = helpers::parse_dmarc(&strings(&case["txt"]));

        if case["expect"].is_null() {
            assert!(result.is_none(), "{id}: expected no DMARC record");

            continue;
        }

        let result = result.unwrap_or_else(|| panic!("{id}: expected a DMARC record"));
        let expect = &case["expect"];

        assert_eq!(
            result.record,
            expect["record"].as_str().expect("record"),
            "{id} record"
        );
        assert_eq!(result.policy(), expect["policy"].as_str(), "{id} policy");

        for (key, value) in expect["tags"].as_object().expect("tags") {
            assert_eq!(
                result.tags.get(key).map(String::as_str),
                value.as_str(),
                "{id} tag {key}"
            );
        }

        assert_eq!(
            result.tags.len(),
            expect["tags"].as_object().expect("tags").len(),
            "{id} tag count"
        );
    }
}

#[test]
fn dkim_vectors() {
    for case in vectors("helpers")["dkim"].as_array().expect("dkim") {
        let id = case["id"].as_str().expect("id");
        let selector = case["selector"].as_str().expect("selector");
        let result = helpers::parse_dkim(selector, &strings(&case["txt"]));

        if case["expect"].is_null() {
            assert!(result.is_none(), "{id}: expected no DKIM record");

            continue;
        }

        let result = result.unwrap_or_else(|| panic!("{id}: expected a DKIM record"));
        let expect = &case["expect"];

        assert_eq!(
            result.selector,
            expect["selector"].as_str().expect("selector"),
            "{id}"
        );
        assert_eq!(
            result.record,
            expect["record"].as_str().expect("record"),
            "{id}"
        );

        for (key, value) in expect["tags"].as_object().expect("tags") {
            assert_eq!(
                result.tags.get(key).map(String::as_str),
                value.as_str(),
                "{id} tag {key}"
            );
        }
    }
}

#[test]
fn helper_query_name_vectors() {
    for case in vectors("helpers")["query_names"]["cases"]
        .as_array()
        .expect("cases")
    {
        let id = case["id"].as_str().expect("id");
        let query_name = case["query_name"].as_str().expect("query_name");
        let domain_name = case["domain"].as_str().expect("domain");

        let transport = Arc::new(FakeTransport::queued(vec![Some(support::reply(
            query_name,
            RecordType::Txt,
            0,
            false,
            &[],
        ))]));

        let dns = Client::new().with_transport(transport.clone());

        match case["helper"].as_str().expect("helper") {
            "spf" => {
                dns.spf(domain_name).expect("spf");
            }
            "dmarc" => {
                dns.dmarc(domain_name).expect("dmarc");
            }
            _ => {
                dns.dkim(domain_name, case["selector"].as_str().expect("selector"))
                    .expect("dkim");
            }
        }

        let sent = transport.sent();

        assert_eq!(sent.len(), 1, "{id}: exactly one query");

        let question = message::decode(&sent[0].query).expect("decodable query");

        assert_eq!(question.question_name, query_name, "{id}");
    }
}

// --------------------------------------------------------------- §3.14 spread

#[test]
fn propagation_vectors() {
    for case in vectors("propagation")["cases"].as_array().expect("cases") {
        let id = case["id"].as_str().expect("id");
        let query = Query::new("example.com", vec![RecordType::A]);
        let result = aggregate(query.clone(), observations(&case["observations"]));
        let expect = &case["expect"];

        assert_eq!(
            result.consistent,
            expect["consistent"] == true,
            "{id} consistent"
        );
        assert_eq!(
            result.expected,
            strings(&expect["expected"]),
            "{id} expected"
        );
        assert_eq!(
            result.succeeded as u64,
            expect["succeeded"].as_u64().expect("succeeded"),
            "{id}"
        );
        assert_eq!(
            result.agreement as u64,
            expect["agreement"].as_u64().expect("agreement"),
            "{id}"
        );

        let order: Vec<&str> = result
            .resolvers
            .iter()
            .map(|one| one.resolver.as_str())
            .collect();

        assert_eq!(order, PROPAGATION_SET.to_vec(), "{id}: reporting order");

        // Reversing the input must not change the winner: the tie-break is on the
        // answer set, never on which resolver replied first.
        let mut reversed = observations(&case["observations"]);
        reversed.reverse();

        let again = aggregate(query, reversed);

        assert_eq!(
            again.expected, result.expected,
            "{id}: aggregation is deterministic"
        );
        assert_eq!(again.consistent, result.consistent, "{id}");
        assert_eq!(again.agreement, result.agreement, "{id}");
    }
}

fn observations(by_preset: &Value) -> Vec<ResolverObservation> {
    PROPAGATION_SET
        .iter()
        .map(|preset| {
            let observed = &by_preset[*preset];
            let mut answer = strings(&observed["answer"]);
            answer.sort();

            let error = observed["error"].as_str().map(|code| {
                let code = match code {
                    "Timeout" => ErrorCode::Timeout,
                    "ServFail" => ErrorCode::ServFail,
                    _ => ErrorCode::ResolverFailure,
                };

                DnsError::new(code, "failed")
            });

            ResolverObservation {
                resolver: (*preset).to_string(),
                address: Resolver::preset(preset).expect("preset").address,
                status: status_from(observed["status"].as_str().expect("status")),
                answer,
                duration_ms: 10,
                error,
            }
        })
        .collect()
}

// ------------------------------------------------------------ §3.13 resolvers

#[test]
fn resolver_vectors() {
    let document = vectors("resolvers");

    for case in document["cases"].as_array().expect("cases") {
        let id = case["id"].as_str().expect("id");
        let input = case["input"].as_str().expect("input");

        if case["valid"] == false {
            assert!(
                Resolver::parse(input).is_err(),
                "{id}: expected {input:?} to be rejected"
            );

            continue;
        }

        let resolver = Resolver::parse(input)
            .unwrap_or_else(|error| panic!("{id}: expected {input:?} to be accepted: {error}"));

        assert_eq!(
            resolver.address,
            case["address"].as_str().expect("address"),
            "{id}"
        );
        assert_eq!(
            u64::from(resolver.port),
            case["port"].as_u64().expect("port"),
            "{id}"
        );
    }

    let default = &document["default"];

    assert_eq!(
        Client::new().resolver().address,
        default["address"].as_str().expect("address")
    );
    assert_eq!(
        u64::from(Client::new().resolver().port),
        default["port"].as_u64().expect("port")
    );

    for entry in document["propagation_set"]
        .as_array()
        .expect("propagation_set")
    {
        let name = entry["name"].as_str().expect("name");

        assert_eq!(
            Resolver::preset(name).expect("preset").address,
            entry["address"].as_str().expect("address")
        );
    }

    assert_ne!(
        Resolver::parse("system").expect("system").label(),
        "system",
        "the system resolver must report an address"
    );
}

// ---------------------------------------------------------------- §6 failures

#[test]
fn rcode_vectors() {
    for case in vectors("errors")["rcode"].as_array().expect("rcode") {
        let id = case["id"].as_str().expect("id");
        let rcode = case["rcode"].as_u64().expect("rcode") as u8;
        let dns = client_replying(rcode);

        let Some(expected) = case["error"].as_str() else {
            let response = dns
                .lookup("example.com", &[RecordType::A])
                .unwrap_or_else(|error| panic!("{id}: expected no error: {error}"));

            assert_eq!(
                response.status.as_str(),
                case["status"].as_str().expect("status"),
                "{id}"
            );
            assert!(
                response.is_empty(),
                "{id}: NODATA is an empty response, not an error"
            );

            continue;
        };

        let error = dns
            .lookup("example.com", &[RecordType::A])
            .unwrap_err_or_panic(&format!("{id}: expected RCODE {rcode} to fail"));

        assert_eq!(error.code().as_str(), expected, "{id}");
        assert_eq!(error.name(), Some("example.com"), "{id}");
        assert_eq!(error.record_type(), Some("A"), "{id}");
        assert_eq!(error.resolver(), Some("1.1.1.1"), "{id}");
    }
}

#[test]
fn validation_never_reaches_the_network() {
    let transport = Arc::new(FakeTransport::queued(Vec::new()));
    let dns = Client::new().with_transport(transport.clone());

    assert_eq!(
        dns.lookup("exa mple.com", &[RecordType::A])
            .unwrap_err()
            .code(),
        ErrorCode::InvalidDomain
    );
    assert_eq!(
        dns.reverse("not-an-ip").unwrap_err().code(),
        ErrorCode::InvalidIpAddress
    );
    assert_eq!(
        RecordType::parse("DNSKEY").unwrap_err().code(),
        ErrorCode::UnsupportedRecordType
    );

    assert_eq!(transport.sent_count(), 0, "no query should have been sent");
}

#[test]
fn nxdomain_and_nodata() {
    assert!(!client_replying(3).exists("example.com").expect("exists"));
    assert!(!client_replying(3)
        .has("example.com", RecordType::Mx)
        .expect("has"));

    assert!(client_replying(0).exists("example.com").expect("exists"));
    assert!(!client_replying(0)
        .has("example.com", RecordType::Mx)
        .expect("has"));

    assert_eq!(
        client_replying(2).exists("example.com").unwrap_err().code(),
        ErrorCode::ServFail,
        "a broken resolver is not evidence of absence"
    );
}

// ------------------------------------------------------------------- helpers

fn client_replying(rcode: u8) -> Client {
    Client::new()
        .with_transport(Arc::new(FakeTransport::responding(echoing(
            rcode,
            Vec::new(),
        ))))
        .with_retries(0)
}

fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .map(|items| {
            items
                .iter()
                .map(|one| one.as_str().unwrap_or_default().to_string())
                .collect()
        })
        .unwrap_or_default()
}

fn status_from(name: &str) -> Status {
    match name {
        "NOERROR" => Status::NoError,
        "NXDOMAIN" => Status::NxDomain,
        "SERVFAIL" => Status::ServFail,
        "REFUSED" => Status::Refused,
        "FORMERR" => Status::FormErr,
        "NOTIMP" => Status::NotImp,
        "TIMEOUT" => Status::Timeout,
        _ => Status::Other,
    }
}

/// `unwrap_err` with a message that names the failing vector.
trait UnwrapErrOrPanic<T> {
    fn unwrap_err_or_panic(self, message: &str) -> DnsError;
}

impl<T: std::fmt::Debug> UnwrapErrOrPanic<T> for Result<T, DnsError> {
    fn unwrap_err_or_panic(self, message: &str) -> DnsError {
        match self {
            Ok(value) => panic!("{message} (got {value:?})"),
            Err(error) => error,
        }
    }
}
