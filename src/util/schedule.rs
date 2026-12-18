//! Small, allocation-reusing scheduling primitives.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::hash::Hash;
use std::time::Instant;

/// Min-heap timer schedule with lazy ghost/postpone eviction and per-item generations.
///
/// Postponed or removed items are healed lazily when they reach the root. Whenever an item's
/// authoritative deadline moves *earlier*, the caller must call [`Schedule::push`] with the
/// earlier deadline so it can surface ahead of other items in the heap.
///
/// Repeated pushes for the same item supersede prior generations so stale copies are
/// discarded on pop rather than re-inserted, and bounded compaction prevents heap growth
/// when one item is repeatedly rescheduled while another remains at the root.
#[derive(Debug)]
pub(crate) struct Schedule<K> {
    heap: BinaryHeap<Reverse<(Instant, u64, K)>>,
    generations: HashMap<K, u64>,
    next_gen: u64,
}

impl<K: Copy + Eq + Hash + Ord> Default for Schedule<K> {
    fn default() -> Self {
        Self {
            heap: BinaryHeap::new(),
            generations: HashMap::new(),
            next_gen: 0,
        }
    }
}

impl<K: Copy + Eq + Hash + Ord> Schedule<K> {
    /// Schedule `item` for `deadline`, superseding any previously queued entry for `item`.
    pub fn push(&mut self, deadline: Instant, item: K) {
        self.next_gen = self.next_gen.wrapping_add(1);
        let generation = self.next_gen;
        self.generations.insert(item, generation);
        self.heap.push(Reverse((deadline, generation, item)));

        let compact_limit = self.generations.len().max(16) * 2;
        if self.heap.len() > compact_limit {
            let generations = &self.generations;
            self.heap
                .retain(|Reverse((_, g, k))| generations.get(k) == Some(g));
        }
    }

    /// Discard any queued entry for `item`.
    pub fn remove(&mut self, item: &K) {
        self.generations.remove(item);
    }

    /// Return the exact earliest live deadline, lazily discarding removed or superseded
    /// items and adjusting entries whose authoritative deadline changed.
    pub fn peek_verified(
        &mut self,
        get_authoritative_deadline: impl Fn(K) -> Option<Instant>,
    ) -> Option<Instant> {
        while let Some(&Reverse((stored_deadline, generation, item))) = self.heap.peek() {
            if self.generations.get(&item) != Some(&generation) {
                self.heap.pop();
                continue;
            }
            match get_authoritative_deadline(item) {
                Some(authoritative_deadline) if authoritative_deadline == stored_deadline => {
                    return Some(stored_deadline);
                }
                Some(authoritative_deadline) => {
                    self.heap.pop();
                    self.heap
                        .push(Reverse((authoritative_deadline, generation, item)));
                }
                None => {
                    self.heap.pop();
                    self.generations.remove(&item);
                }
            }
        }
        None
    }

    /// Pop the next live item whose authoritative deadline is `<= now`, lazily discarding
    /// removed or superseded items and re-queuing postponed entries.
    pub fn pop_due(
        &mut self,
        now: Instant,
        get_authoritative_deadline: impl Fn(K) -> Option<Instant>,
    ) -> Option<K> {
        while let Some(&Reverse((stored_deadline, generation, item))) = self.heap.peek() {
            if stored_deadline > now {
                return None;
            }
            self.heap.pop();
            if self.generations.get(&item) != Some(&generation) {
                continue;
            }
            match get_authoritative_deadline(item) {
                Some(authoritative_deadline) if authoritative_deadline <= now => {
                    self.generations.remove(&item);
                    return Some(item);
                }
                Some(authoritative_deadline) => {
                    self.heap
                        .push(Reverse((authoritative_deadline, generation, item)));
                }
                None => {
                    self.generations.remove(&item);
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::time::{Duration, Instant};

    use super::Schedule;

    #[test]
    fn repeated_pushes_discard_stale_generations_and_stay_bounded() {
        let now = Instant::now();
        let mut sched = Schedule::default();
        let mut deadlines = HashMap::from([
            (1u32, now + Duration::from_secs(1)),
            (2u32, now + Duration::from_secs(5)),
        ]);

        sched.push(deadlines[&1], 1);
        for _ in 0..1_000 {
            sched.push(deadlines[&2], 2);
        }
        assert!(
            sched.heap.len() <= 32,
            "compaction must bound superseded entries, got {}",
            sched.heap.len()
        );

        // Moving item 2 earlier supersedes its 5s entry and surfaces ahead of item 1.
        let earlier = now + Duration::from_millis(500);
        deadlines.insert(2, earlier);
        sched.push(earlier, 2);

        assert_eq!(
            sched.peek_verified(|k| deadlines.get(&k).copied()),
            Some(earlier)
        );
        assert_eq!(
            sched.pop_due(earlier, |k| deadlines.get(&k).copied()),
            Some(2)
        );
        assert_eq!(
            sched.peek_verified(|k| deadlines.get(&k).copied()),
            Some(deadlines[&1])
        );
    }
}
