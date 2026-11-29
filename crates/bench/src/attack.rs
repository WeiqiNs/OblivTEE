//! The host's attack: recover which record each query asked for from the storage trace alone.
//!
//! The attacker sees, per query, the location it touched (a row for the baselines, the access path's leaf for an
//! ORAM) and knows the popularity order of the records. Frequency matching: rank locations by how often they were
//! touched, map the `r`-th most touched location to the `r`-th most popular record, and guess that record for every
//! query that touched the location. The same attacker runs against every store.
#![expect(
    clippy::cast_precision_loss,
    reason = "statistics over counts far below 2^52"
)]

use std::collections::HashMap;

use oram::{BucketIndex, Event};

/// How a store's per-query location is read off its host trace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Observe {
    /// One row read per query (the baselines): the location is that row.
    Row,
    /// An ORAM reading `paths_per_access` paths of `depth + 1` buckets per query: the location is the access path's
    /// leaf (the first path; the others, if any, are public eviction paths).
    AccessPath {
        /// The tree depth.
        depth: u32,
        /// Paths read per query.
        paths_per_access: usize,
    },
}

/// The location each query touched, in query order.
#[must_use]
pub fn locations(events: &[Event], observe: Observe) -> Vec<u64> {
    let reads: Vec<BucketIndex> = events
        .iter()
        .filter_map(|e| {
            if let Event::Read(b) = e {
                Some(*b)
            } else {
                None
            }
        })
        .collect();
    match observe {
        Observe::Row => reads.into_iter().map(|b| b.0).collect(),
        Observe::AccessPath {
            depth,
            paths_per_access,
        } => {
            let per_path = depth as usize + 1;
            reads
                .chunks_exact(per_path * paths_per_access)
                .filter_map(|access| access.get(depth as usize))
                .map(|leaf_bucket| leaf_bucket.0)
                .collect()
        }
    }
}

/// The attacker's guess for each query, by frequency matching locations to popularity ranks.
#[must_use]
pub fn frequency_match(locations: &[u64]) -> Vec<u64> {
    let mut counts: HashMap<u64, u64> = HashMap::new();
    for &location in locations {
        *counts.entry(location).or_default() += 1;
    }
    let mut ranked: Vec<(u64, u64)> = counts.into_iter().collect();
    ranked.sort_unstable_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let guess_of: HashMap<u64, u64> = ranked
        .into_iter()
        .enumerate()
        .map(|(rank, (location, _))| (location, rank as u64))
        .collect();
    locations
        .iter()
        .map(|location| guess_of.get(location).copied().unwrap_or(0))
        .collect()
}

/// The fraction of guesses equal to the true query ids.
#[must_use]
pub fn accuracy(guesses: &[u64], truth: &[u64]) -> f64 {
    let correct = guesses.iter().zip(truth).filter(|(g, t)| g == t).count();
    correct as f64 / truth.len().max(1) as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frequency_matching_maps_the_most_touched_location_to_the_most_popular_id() {
        let locations = [7, 7, 7, 3, 3, 9];
        assert_eq!(frequency_match(&locations), [0, 0, 0, 1, 1, 2]);
        assert!((accuracy(&[0, 1, 2], &[0, 1, 0]) - 2.0 / 3.0).abs() < 1e-12);
    }

    #[test]
    fn locations_take_the_access_path_leaf_of_each_query() {
        let path = |leaf_bucket: u64| {
            [
                Event::Read(BucketIndex(0)),
                Event::Read(BucketIndex(leaf_bucket)),
            ]
        };
        let events: Vec<Event> = [path(1), path(2), path(2)].into_iter().flatten().collect();
        let observe = Observe::AccessPath {
            depth: 1,
            paths_per_access: 1,
        };
        assert_eq!(locations(&events, observe), [1, 2, 2]);
        let circuit = Observe::AccessPath {
            depth: 1,
            paths_per_access: 3,
        };
        let events: Vec<Event> = [path(1), path(2), path(1)].into_iter().flatten().collect();
        assert_eq!(locations(&events, circuit), [1]);
    }
}
