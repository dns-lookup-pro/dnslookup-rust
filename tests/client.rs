//! Client behavior that the vectors describe but do not exercise end to end.

mod support;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use dns_lookup_pro::{message, Client, ErrorCode, Record, RecordType, Status};
use support::{a_answer, echoing, reply, txt_answer, FakeTransport, IdMode};

fn with_a(address: &str) -> Client {
    Client::new().with_transport(Arc::new(FakeTransport::responding(echoing(
        0,
        vec![(RecordType::A, vec![a_answer(address, 300)])],
    ))))
}

#[test]
fn response_shape_matches_the_specification() {
    let response = with_a("93.184.216.34")
        .lookup("EXAMPLE.com.", &[RecordType::A])
        .expect("lookup");

    assert_eq!(response.query.name, "example.com");
    assert_eq!(response.query.record_type(), Some(RecordType::A));
    assert_eq!(response.status, Status::NoError);
    assert_eq!(response.resolver, "1.1.1.1");

    let json = response.to_json();

    for key in ["query", "status", "records", "resolver", "duration_ms"] {
        assert!(
            json.contains(&format!("\"{key}\"")),
            "the response must serialize {key:?}"
        );
    }
}

#[test]
fn query_type_is_null_when_several_were_requested() {
    let dns =
        Client::new().with_transport(Arc::new(FakeTransport::responding(echoing(0, Vec::new()))));

    let response = dns
        .lookup("example.com", &[RecordType::A, RecordType::Mx])
        .expect("lookup");

    assert_eq!(response.query.record_type(), None);
    assert_eq!(response.query.types, vec![RecordType::A, RecordType::Mx]);
    assert!(response.to_json().contains("\"type\":null"));
}

#[test]
fn a_repeated_type_is_queried_once() {
    let transport = Arc::new(FakeTransport::responding(echoing(0, Vec::new())));
    let dns = Client::new().with_transport(transport.clone());

    dns.lookup(
        "example.com",
        &[RecordType::A, RecordType::A, RecordType::A],
    )
    .expect("lookup");

    assert_eq!(transport.sent_count(), 1);
}

#[test]
fn multi_type_lookup_orders_records_by_requested_type() {
    let transport = Arc::new(FakeTransport::responding(echoing(
        0,
        vec![
            (RecordType::A, vec![a_answer("1.2.3.4", 300)]),
            (RecordType::Txt, vec![txt_answer("hello", 300)]),
        ],
    )));

    let response = Client::new()
        .with_transport(transport)
        .lookup("example.com", &[RecordType::Txt, RecordType::A])
        .expect("lookup");

    let types: Vec<RecordType> = response.records.iter().map(Record::record_type).collect();

    assert_eq!(types, vec![RecordType::Txt, RecordType::A]);
}

#[test]
fn by_type_lists_every_requested_type_even_when_empty() {
    let transport = Arc::new(FakeTransport::responding(echoing(
        0,
        vec![(RecordType::A, vec![a_answer("1.2.3.4", 300)])],
    )));

    let response = Client::new()
        .with_transport(transport)
        .lookup(
            "example.com",
            &[RecordType::A, RecordType::Mx, RecordType::Txt],
        )
        .expect("lookup");

    let grouped = response.by_type();

    assert_eq!(grouped.len(), 3);
    assert_eq!(grouped[&RecordType::A].len(), 1);
    assert!(grouped[&RecordType::Mx].is_empty());
}

#[test]
fn a_partial_multi_type_failure_still_returns_what_was_found() {
    let transport = Arc::new(FakeTransport::responding(|query: &[u8]| {
        let question = message::decode(query).expect("decodable query");
        let record_type = RecordType::from_code(question.question_type).unwrap_or(RecordType::A);

        // The name exists for A and not for MX — the A answer must survive.
        if record_type == RecordType::Mx {
            reply(&question.question_name, record_type, 3, false, &[])
        } else {
            reply(
                &question.question_name,
                record_type,
                0,
                false,
                &[a_answer("1.2.3.4", 300)],
            )
        }
    }));

    let response = Client::new()
        .with_transport(transport)
        .lookup("example.com", &[RecordType::A, RecordType::Mx])
        .expect("a partial success must not fail");

    assert_eq!(response.status, Status::NoError);
    assert_eq!(response.len(), 1);
    assert_eq!(response.records[0].record_type(), RecordType::A);
}

#[test]
fn every_type_nxdomain_fails() {
    let dns =
        Client::new().with_transport(Arc::new(FakeTransport::responding(echoing(3, Vec::new()))));

    let error = dns
        .lookup("example.com", &[RecordType::A, RecordType::Mx])
        .unwrap_err();

    assert_eq!(error.code(), ErrorCode::NxDomain);
}

#[test]
fn retries_use_a_fresh_transaction_id() {
    let transport = Arc::new(FakeTransport::queued(vec![
        None,
        Some(reply("example.com", RecordType::A, 0, false, &[])),
    ]));

    Client::new()
        .with_transport(transport.clone())
        .with_retries(1)
        .lookup("example.com", &[RecordType::A])
        .expect("lookup");

    let sent = transport.sent();

    assert_eq!(sent.len(), 2);
    assert_ne!(
        u16::from_be_bytes([sent[0].query[0], sent[0].query[1]]),
        u16::from_be_bytes([sent[1].query[0], sent[1].query[1]]),
        "each attempt must use a new transaction id"
    );
}

#[test]
fn retries_are_bounded() {
    let transport = Arc::new(FakeTransport::queued(vec![None, None, None, None]));

    let error = Client::new()
        .with_transport(transport.clone())
        .with_retries(2)
        .lookup("example.com", &[RecordType::A])
        .unwrap_err();

    assert_eq!(error.code(), ErrorCode::Timeout);
    assert_eq!(transport.sent_count(), 3, "retries(2) means three attempts");
}

#[test]
fn a_truncated_reply_is_refetched_over_tcp() {
    let transport = Arc::new(FakeTransport::queued(vec![
        Some(reply("example.com", RecordType::A, 0, true, &[])),
        Some(reply(
            "example.com",
            RecordType::A,
            0,
            false,
            &[a_answer("1.2.3.4", 300)],
        )),
    ]));

    let records = Client::new()
        .with_transport(transport.clone())
        .a("example.com")
        .expect("a");

    let sent = transport.sent();

    assert_eq!(sent.len(), 2);
    assert!(!sent[0].tcp, "the first attempt is UDP");
    assert!(sent[1].tcp, "a truncated reply must be refetched over TCP");
    assert_eq!(records[0].value(), "1.2.3.4");
}

#[test]
fn a_mismatched_reply_is_discarded() {
    let packet = reply(
        "example.com",
        RecordType::A,
        0,
        false,
        &[a_answer("6.6.6.6", 300)],
    );

    let dns = Client::new()
        .with_transport(Arc::new(
            FakeTransport::queued(vec![Some(packet.clone()), Some(packet)])
                .with_id(IdMode::Corrupt),
        ))
        .with_retries(1);

    assert_eq!(
        dns.lookup("example.com", &[RecordType::A])
            .unwrap_err()
            .code(),
        ErrorCode::ResolverFailure
    );

    let elsewhere = reply("elsewhere.example.com", RecordType::A, 0, false, &[]);

    let other = Client::new()
        .with_transport(Arc::new(FakeTransport::queued(vec![
            Some(elsewhere.clone()),
            Some(elsewhere),
        ])))
        .with_retries(1);

    assert_eq!(
        other
            .lookup("example.com", &[RecordType::A])
            .unwrap_err()
            .code(),
        ErrorCode::ResolverFailure
    );
}

#[test]
fn builders_reject_nonsense_and_return_copies() {
    let dns = Client::new();

    assert!(dns.with_timeout(Duration::ZERO).is_err());
    assert!(dns.with_resolver("dns.google").is_err());

    let quad9 = dns.with_resolver("quad9").expect("quad9");

    assert_eq!(
        dns.resolver().address,
        "1.1.1.1",
        "the original is untouched"
    );
    assert_eq!(quad9.resolver().address, "9.9.9.9");
}

#[test]
fn the_configured_resolver_is_queried_and_reported() {
    let transport = Arc::new(FakeTransport::responding(echoing(0, Vec::new())));

    let response = Client::new()
        .with_transport(transport.clone())
        .with_resolver("quad9")
        .expect("quad9")
        .lookup("example.com", &[RecordType::A])
        .expect("lookup");

    assert_eq!(response.resolver, "9.9.9.9");
    assert_eq!(transport.sent()[0].resolver.address, "9.9.9.9");
}

#[test]
fn propagation_queries_every_public_resolver() {
    let transport = Arc::new(FakeTransport::responding(echoing(
        0,
        vec![(RecordType::A, vec![a_answer("1.2.3.4", 300)])],
    )));

    let result = Client::new()
        .with_transport(transport.clone())
        .propagation("example.com", RecordType::A)
        .expect("propagation");

    assert_eq!(transport.sent_count(), 5);
    assert!(result.consistent);
    assert_eq!(result.expected, vec!["1.2.3.4".to_string()]);
    assert_eq!(result.succeeded, 5);
}

#[test]
fn propagation_records_a_failure_without_failing() {
    let packet = reply(
        "example.com",
        RecordType::A,
        0,
        false,
        &[a_answer("1.2.3.4", 300)],
    );

    let mut by_preset = HashMap::new();
    by_preset.insert("cloudflare".to_string(), Some(packet.clone()));
    by_preset.insert("google".to_string(), Some(packet.clone()));
    by_preset.insert("quad9".to_string(), None);
    by_preset.insert("opendns".to_string(), Some(packet.clone()));
    by_preset.insert("adguard".to_string(), Some(packet));

    let result = Client::new()
        .with_transport(Arc::new(FakeTransport::per_preset(by_preset)))
        .propagation("example.com", RecordType::A)
        .expect("propagation must not fail for one bad resolver");

    assert!(
        result.consistent,
        "a failed resolver is excluded, not counted as disagreement"
    );
    assert_eq!(result.succeeded, 4);
    assert_eq!(result.resolvers[2].resolver, "quad9");
    assert_eq!(
        result.resolvers[2]
            .error
            .as_ref()
            .map(dns_lookup_pro::DnsError::code),
        Some(ErrorCode::Timeout)
    );
}

#[test]
fn reverse_reports_no_hostname_without_failing() {
    let result = Client::new()
        .with_transport(Arc::new(FakeTransport::responding(echoing(3, Vec::new()))))
        .reverse("8.8.8.8")
        .expect("reverse must not fail for an unmapped address");

    assert_eq!(result.hostname(), None);
    assert!(result.hostnames.is_empty());
    assert!(!result.found());
    assert_eq!(result.ip, "8.8.8.8");
}

#[test]
fn reverse_canonicalizes_the_address_it_reports() {
    let result = Client::new()
        .with_transport(Arc::new(FakeTransport::responding(echoing(0, Vec::new()))))
        .reverse("2606:4700:4700:0000::1111")
        .expect("reverse");

    assert_eq!(result.ip, "2606:4700:4700::1111");
}
