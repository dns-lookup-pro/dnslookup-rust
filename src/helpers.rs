//! SPF, DMARC and DKIM parsing (SPEC.md §3.7–3.9).
//!
//! Parsing stops at the syntactic level: terms are split out and identified, but
//! includes are not followed and policies are not evaluated. Evaluating SPF or
//! DMARC means resolving further records and belongs to a mail-policy library, not
//! a DNS lookup SDK.

use std::collections::BTreeMap;

/// A parsed SPF record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpfResult {
    /// The record as published.
    pub record: String,
    /// Every term after `v=spf1`, in document order.
    pub mechanisms: Vec<String>,
    /// The last `all` term, e.g. `~all` — `None` when the record has none.
    pub all: Option<String>,
    /// How many SPF records the domain publishes; more than one is a
    /// misconfiguration.
    pub count: usize,
}

impl SpfResult {
    /// Whether the domain publishes more than one SPF record, which is invalid.
    pub fn is_ambiguous(&self) -> bool {
        self.count > 1
    }
}

/// A parsed DMARC record from `_dmarc.<domain>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DmarcResult {
    /// The record as published.
    pub record: String,
    /// The parsed tags, keys lowercased.
    pub tags: BTreeMap<String, String>,
}

impl DmarcResult {
    /// The `p` tag: none, quarantine, or reject.
    pub fn policy(&self) -> Option<&str> {
        self.tags.get("p").map(String::as_str)
    }

    /// The `sp` tag — the policy for subdomains, when it differs.
    pub fn subdomain_policy(&self) -> Option<&str> {
        self.tags.get("sp").map(String::as_str)
    }

    /// The `pct` tag, defaulting to 100 as the RFC specifies.
    pub fn percentage(&self) -> u32 {
        self.tags
            .get("pct")
            .and_then(|value| value.parse().ok())
            .unwrap_or(100)
    }
}

/// A parsed DKIM key from `<selector>._domainkey.<domain>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DkimResult {
    /// The selector that was queried.
    pub selector: String,
    /// The record as published.
    pub record: String,
    /// The parsed tags, keys lowercased.
    pub tags: BTreeMap<String, String>,
}

impl DkimResult {
    /// The base64 `p` tag. An empty value means the key was revoked.
    pub fn public_key(&self) -> Option<&str> {
        self.tags.get("p").map(String::as_str)
    }

    /// The RFC 6376 revocation form: a present but empty `p` tag.
    pub fn is_revoked(&self) -> bool {
        self.tags.get("p").is_some_and(|value| value.is_empty())
    }

    /// The `k` tag; RFC 6376 defaults it to rsa.
    pub fn key_type(&self) -> &str {
        self.tags.get("k").map_or("rsa", String::as_str)
    }
}

/// Selects and parses the SPF record among a domain's TXT records.
pub fn parse_spf(texts: &[String]) -> Option<SpfResult> {
    let found: Vec<&String> = texts
        .iter()
        .filter(|text| text.len() >= 6 && text[..6].eq_ignore_ascii_case("v=spf1"))
        .collect();

    let record = found.first()?;

    // Drop the version term; everything after it is a mechanism or a modifier.
    let mechanisms: Vec<String> = record
        .split_whitespace()
        .skip(1)
        .map(str::to_string)
        .collect();

    // The last `all` term is the effective one; anything after it is unreachable.
    let all = mechanisms.iter().rfind(|term| is_all_term(term)).cloned();

    Some(SpfResult {
        record: (*record).clone(),
        mechanisms,
        all,
        count: found.len(),
    })
}

/// Selects and parses the DMARC record among the TXT records of `_dmarc`.
pub fn parse_dmarc(texts: &[String]) -> Option<DmarcResult> {
    texts
        .iter()
        .find(|text| {
            let trimmed = text.trim();

            trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("v=DMARC1")
        })
        .map(|record| DmarcResult {
            record: record.clone(),
            tags: parse_tags(record),
        })
}

/// Selects and parses the DKIM key among the TXT records of a selector name.
///
/// A record is recognized by the presence of a `p=` tag rather than by `v=DKIM1`:
/// the version tag is recommended but plenty of live keys omit it, and a key
/// without a `p` tag is not usable regardless of what else it says.
pub fn parse_dkim(selector: &str, texts: &[String]) -> Option<DkimResult> {
    for record in texts {
        let tags = parse_tags(record);

        if tags.contains_key("p") {
            return Some(DkimResult {
                selector: selector.to_string(),
                record: record.clone(),
                tags,
            });
        }
    }

    None
}

/// Parses the `tag=value; tag=value` form shared by DMARC and DKIM.
///
/// Keys are lowercased; values are trimmed but otherwise kept verbatim, because a
/// DKIM public key and a DMARC reporting URI both carry characters that would not
/// survive further interpretation.
pub fn parse_tags(record: &str) -> BTreeMap<String, String> {
    let mut tags = BTreeMap::new();

    for raw in record.split(';') {
        let term = raw.trim();

        // Split on the first '=' only: values legitimately contain more, from
        // base64 padding to reporting URIs with options.
        let Some((key, value)) = term.split_once('=') else {
            continue;
        };

        let key = key.trim().to_lowercase();

        if key.is_empty() {
            continue;
        }

        tags.insert(key, value.trim().to_string());
    }

    tags
}

fn is_all_term(term: &str) -> bool {
    let rest = term.strip_prefix(['-', '+', '~', '?']).unwrap_or(term);

    rest.eq_ignore_ascii_case("all")
}
