//! Whether a name resolves the same way everywhere (SPEC.md §3.14).
//!
//! The aggregation rules live in [`aggregate`] rather than in the client so that
//! they can be tested against the specification's vectors without a network.

use std::collections::BTreeMap;

use crate::error::DnsError;
use crate::response::Query;
use crate::types::Status;

/// What one public resolver answered.
///
/// NXDOMAIN counts as a successful observation: a name that is uniformly absent
/// everywhere is a consistent state, not a failure to measure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolverObservation {
    /// The preset name: cloudflare, google, quad9, opendns, adguard.
    pub resolver: String,
    /// The address queried.
    pub address: String,
    /// What the resolver reported.
    pub status: Status,
    /// Record values, sorted ascending, so ordering differences between resolvers
    /// do not count as inconsistency.
    pub answer: Vec<String>,
    /// How long this resolver took.
    pub duration_ms: u64,
    /// `None` when the resolver answered at all.
    pub error: Option<DnsError>,
}

impl ResolverObservation {
    /// Whether this resolver answered.
    pub fn succeeded(&self) -> bool {
        self.error.is_none()
    }
}

/// Whether the public resolvers agree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropagationResult {
    /// What was asked.
    pub query: Query,
    /// True only when every successful resolver returned [`Self::expected`] and at
    /// least two answered.
    pub consistent: bool,
    /// The answer set shared by the largest number of successful resolvers.
    pub expected: Vec<String>,
    /// Every observation, in reporting order.
    pub resolvers: Vec<ResolverObservation>,
    /// Successful resolvers whose answer matched [`Self::expected`].
    pub agreement: usize,
    /// Resolvers that answered at all, whatever they said.
    pub succeeded: usize,
}

impl PropagationResult {
    /// The resolvers whose answer differs from [`Self::expected`] — what to act on.
    pub fn disagreeing(&self) -> Vec<&ResolverObservation> {
        self.resolvers
            .iter()
            .filter(|observation| observation.succeeded() && observation.answer != self.expected)
            .collect()
    }
}

/// Applies the consistency rules of SPEC.md §3.14.
///
/// `observations` must already be in reporting order.
pub fn aggregate(query: Query, observations: Vec<ResolverObservation>) -> PropagationResult {
    // Group identical answer sets. The joined form is both the grouping key and
    // the tie-breaker, so the winner never depends on iteration order.
    let mut groups: BTreeMap<String, (Vec<String>, usize)> = BTreeMap::new();
    let mut succeeded = 0usize;

    for observation in &observations {
        if !observation.succeeded() {
            continue;
        }

        succeeded += 1;

        let key = observation.answer.join("\n");
        let entry = groups
            .entry(key)
            .or_insert_with(|| (observation.answer.clone(), 0));

        entry.1 += 1;
    }

    let mut expected: Vec<String> = Vec::new();
    let mut agreement = 0usize;

    // BTreeMap iterates in sorted key order, so the first group with the highest
    // vote count is also the lexicographically smallest — the specification's
    // tie-break, for free.
    for (answer, votes) in groups.values() {
        if *votes > agreement {
            agreement = *votes;
            expected = answer.clone();
        }
    }

    PropagationResult {
        query,
        // One agreeing resolver is not agreement; it is a single data point.
        consistent: succeeded >= 2 && agreement == succeeded,
        expected,
        resolvers: observations,
        agreement,
        succeeded,
    }
}
