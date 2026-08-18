//! End-to-end tests against live public resolvers.
//!
//! Behind the `network-tests` feature: they need a network, and they assert on
//! records that belong to somebody else and can change.
//!
//! ```sh
//! cargo test --features network-tests
//! ```

#![cfg(feature = "network-tests")]

use std::time::Duration;

use dns_lookup_pro::{Client, ErrorCode, Record, RecordType};

fn client() -> Client {
    Client::new()
        .with_timeout(Duration::from_secs(3))
        .expect("a positive timeout")
        .with_retries(1)
}

/// A label no zone will have delegated.
fn random_label() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_nanos());

    format!("{nanos:x}")
}

#[test]
fn resolves_a_records() {
    let records = client().a("example.com").expect("a");

    assert!(
        !records.is_empty(),
        "example.com should publish an A record"
    );
    assert!(records[0].ttl().unwrap_or(0) > 0);
}

#[test]
fn resolves_aaaa_records() {
    let records = client().aaaa("one.one.one.one").expect("aaaa");

    assert!(!records.is_empty(), "one.one.one.one should publish IPv6");
    assert!(records[0].value().contains(':'));
}

#[test]
fn sorts_mx_records_by_priority() {
    let records = client().mx("gmail.com").expect("mx");

    assert!(!records.is_empty());

    let priorities: Vec<u16> = records
        .iter()
        .filter_map(|record| match record {
            Record::Mx(mx) => Some(mx.priority),
            _ => None,
        })
        .collect();

    let mut sorted = priorities.clone();
    sorted.sort_unstable();

    assert_eq!(
        priorities, sorted,
        "mx() must return records in priority order"
    );
}

#[test]
fn reads_nameservers_in_sorted_order() {
    let nameservers = client().nameservers("example.com").expect("nameservers");

    assert!(!nameservers.is_empty());

    let mut sorted = nameservers.clone();
    sorted.sort();

    assert_eq!(nameservers, sorted);
}

#[test]
fn reverses_ipv4_and_ipv6() {
    let dns = client();

    assert_eq!(
        dns.reverse("8.8.8.8").expect("reverse").hostname(),
        Some("dns.google")
    );
    assert_eq!(
        dns.reverse("2001:4860:4860::8888")
            .expect("reverse")
            .hostname(),
        Some("dns.google")
    );
}

#[test]
fn reads_spf_and_dmarc() {
    let dns = client();

    let spf = dns
        .spf("google.com")
        .expect("spf")
        .expect("google.com publishes SPF");

    assert!(spf.record.starts_with("v=spf1"));

    let dmarc = dns
        .dmarc("google.com")
        .expect("dmarc")
        .expect("google.com publishes DMARC");

    assert!(dmarc.policy().is_some());
}

#[test]
fn all_returns_several_record_types() {
    let response = client().all("google.com").expect("all");
    let grouped = response.by_type();

    assert!(!grouped[&RecordType::A].is_empty());
    assert!(!grouped[&RecordType::Soa].is_empty());
}

#[test]
fn a_nonexistent_domain_fails_with_nxdomain() {
    let error = client()
        .lookup(
            &format!("does-not-exist-{}.com", random_label()),
            &[RecordType::A],
        )
        .unwrap_err();

    assert_eq!(error.code(), ErrorCode::NxDomain);
}

#[test]
fn exists_distinguishes_present_from_absent() {
    let dns = client();

    assert!(dns.exists("example.com").expect("exists"));
    assert!(!dns
        .exists(&format!("nx-{}.google.com", random_label()))
        .expect("exists"));
}

#[test]
fn nodata_is_not_absence() {
    // example.com answers NOERROR with no records for names under it. That is
    // NODATA, not NXDOMAIN, and the name counts as existing.
    let dns = client();
    let name = format!("nodata-{}.example.com", random_label());

    assert!(dns.exists(&name).expect("exists"));
    assert!(dns
        .lookup(&name, &[RecordType::A])
        .expect("lookup")
        .is_empty());
}

#[test]
fn propagation_agrees_on_a_stable_name() {
    let result = client()
        .propagation("example.com", RecordType::A)
        .expect("propagation");

    assert_eq!(result.resolvers.len(), 5);
    assert!(
        result.succeeded >= 2,
        "at least two public resolvers should answer"
    );
    assert!(
        result.consistent,
        "example.com should resolve identically everywhere"
    );
}

#[test]
fn a_custom_resolver_is_used_and_reported() {
    let response = client()
        .with_resolver("9.9.9.9")
        .expect("quad9")
        .lookup("example.com", &[RecordType::A])
        .expect("lookup");

    assert_eq!(response.resolver, "9.9.9.9");
    assert!(!response.is_empty());
}

#[test]
fn multi_chunk_txt_records_are_joined() {
    let records = client().txt("google.com").expect("txt");

    assert!(!records.is_empty());

    for record in &records {
        if let Record::Txt(txt) = record {
            assert_eq!(txt.text(), txt.chunks.concat());
        }
    }
}
