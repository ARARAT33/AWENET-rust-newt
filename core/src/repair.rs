use crate::replication::{PlacementPlan, ReplicaHealth, REQUIRED_REPLICAS};
use std::collections::BTreeSet;

/// Plan repair targets for shards with missing replicas.
///
/// `health` must come from honest accounting (see
/// `replication::assess_confirmed`): if merely known peers were counted as
/// available shards, genuinely missing replicas would look healthy and no
/// repair would be planned. `candidate_nodes` are only potential repair
/// targets; being a candidate never makes a shard available.
pub fn plan_repairs(
    plan: &PlacementPlan,
    health: &[ReplicaHealth],
    candidate_nodes: &BTreeSet<String>,
) -> Vec<(u16, Vec<String>)> {
    let mut out = Vec::new();
    for h in health.iter().filter(|h| h.missing_replicas > 0) {
        if let Some(p) = plan
            .placements
            .iter()
            .find(|p| p.shard_index == h.shard_index)
        {
            // Never plan a repair onto a planned node or onto a node that
            // already holds a confirmed available replica of this shard.
            let used: BTreeSet<_> = p
                .nodes
                .iter()
                .chain(h.available_nodes.iter())
                .cloned()
                .collect();
            let mut candidates: Vec<_> = candidate_nodes
                .iter()
                .filter(|n| !used.contains(*n))
                .cloned()
                .collect();
            candidates.sort();
            let take = REQUIRED_REPLICAS.saturating_sub(h.available_nodes.len());
            candidates.truncate(take);
            if candidates.len() == take {
                out.push((h.shard_index, candidates));
            }
        }
    }
    out
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::replication::build_plan;
    #[test]
    fn repairs_missing_replicas() {
        let ns: Vec<_> = (0..5).map(|i| format!("n{i}")).collect();
        let p = build_plan([1; 32], &ns).unwrap();
        let online = BTreeSet::from_iter(
            p.placements[0].nodes[..2]
                .iter()
                .cloned()
                .chain(std::iter::once("n4".into())),
        );
        let h = crate::replication::assess(&p, &online);
        let repairs = plan_repairs(&p, &h, &online);
        assert!(!repairs.is_empty());
    }

    #[test]
    fn known_peers_without_confirmation_still_need_repair() {
        // All planned nodes are known peers, but no placement was ever
        // confirmed: health must report every replica missing, so repair
        // planning is not suppressed by fake availability. With enough
        // non-planned candidates, a full repair set is planned.
        let ns: Vec<_> = (0..8).map(|i| format!("n{i}")).collect();
        let p = build_plan([1; 32], &ns).unwrap();
        let known: BTreeSet<_> = ns.iter().cloned().collect();
        let h =
            crate::replication::assess_confirmed(&p, &std::collections::BTreeMap::new(), &known);
        assert!(h.iter().all(|s| s.missing_replicas == REQUIRED_REPLICAS));
        let repairs = plan_repairs(&p, &h, &known);
        assert_eq!(repairs.len(), p.placements.len());
        assert!(repairs
            .iter()
            .all(|(_, targets)| targets.len() == REQUIRED_REPLICAS));
    }
}
