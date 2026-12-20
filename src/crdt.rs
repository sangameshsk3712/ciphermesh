use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrdtItem {
    pub id: String,
    pub title: String,
    pub note: String,
    pub category: String,
    pub updated_at_ms: i64,
    pub updated_by: String,
    pub clock: HashMap<String, u64>,
    pub deleted: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConflictResolution {
    pub item_id: String,
    pub winner: String,
    pub loser: String,
    pub reason: String,
}

fn merge_clocks(a: &HashMap<String, u64>, b: &HashMap<String, u64>) -> HashMap<String, u64> {
    let mut out = a.clone();
    for (k, v) in b {
        let entry = out.entry(k.clone()).or_insert(0);
        *entry = (*entry).max(*v);
    }
    out
}

fn dominates(a: &HashMap<String, u64>, b: &HashMap<String, u64>) -> bool {
    let keys: HashSet<&String> = a.keys().chain(b.keys()).collect();
    let mut strictly_greater = false;
    for k in keys {
        let va = *a.get(k).unwrap_or(&0);
        let vb = *b.get(k).unwrap_or(&0);
        if va < vb {
            return false;
        }
        if va > vb {
            strictly_greater = true;
        }
    }
    strictly_greater
}

/// Deterministic Vector Clock + LWW-Element-Set CRDT merge.
pub fn merge_replicas(
    local: &HashMap<String, CrdtItem>,
    remote: &HashMap<String, CrdtItem>,
) -> (HashMap<String, CrdtItem>, Vec<ConflictResolution>) {
    let keys: HashSet<&String> = local.keys().chain(remote.keys()).collect();
    let mut merged = HashMap::new();
    let mut conflicts = Vec::new();

    for id in keys {
        match (local.get(id), remote.get(id)) {
            (Some(a), None) => {
                merged.insert(id.clone(), a.clone());
            }
            (None, Some(b)) => {
                merged.insert(id.clone(), b.clone());
            }
            (Some(a), Some(b)) => {
                let clock = merge_clocks(&a.clock, &b.clock);
                if a.note == b.note && a.title == b.title && a.deleted == b.deleted {
                    let mut item = a.clone();
                    item.clock = clock;
                    merged.insert(id.clone(), item);
                } else if dominates(&b.clock, &a.clock) {
                    let mut item = b.clone();
                    item.clock = clock;
                    merged.insert(id.clone(), item);
                } else if dominates(&a.clock, &b.clock) {
                    let mut item = a.clone();
                    item.clock = clock;
                    merged.insert(id.clone(), item);
                } else {
                    let b_wins = b.updated_at_ms > a.updated_at_ms
                        || (b.updated_at_ms == a.updated_at_ms && b.updated_by > a.updated_by);
                    let (winner, loser) = if b_wins { (b, a) } else { (a, b) };
                    let mut item = winner.clone();
                    item.clock = clock;
                    merged.insert(id.clone(), item);
                    conflicts.push(ConflictResolution {
                        item_id: id.clone(),
                        winner: winner.updated_by.clone(),
                        loser: loser.updated_by.clone(),
                        reason: "Concurrent vector-clock fork resolved by deterministic LWW".into(),
                    });
                }
            }
            (None, None) => {}
        }
    }

    (merged, conflicts)
}
