//! Small, allocation-reusing scheduling and indexed-collection primitives.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::hash::Hash;
use std::time::Instant;

/// Min-heap timer schedule with lazy ghost/postpone eviction (inspired by Waimea
/// Edge's `monotime::Schedule`).
///
/// Entries are never removed mid-heap: removed keys or postponed deadlines are
/// dropped or re-inserted only when they reach the root, keeping steady-state
/// updates allocation-free and avoiding index/slot bookkeeping.
#[derive(Debug)]
pub(crate) struct Schedule<K>(BinaryHeap<Reverse<(Instant, K)>>);

impl<K: Copy + Ord> Default for Schedule<K> {
    fn default() -> Self {
        Self(BinaryHeap::new())
    }
}

impl<K: Copy + Ord> Schedule<K> {
    pub fn push(&mut self, at: Instant, key: K) {
        self.0.push(Reverse((at, key)));
    }

    /// Return the exact earliest live deadline, lazily discarding removed keys
    /// and advancing postponed entries.
    pub fn peek_verified(&mut self, actual: impl Fn(K) -> Option<Instant>) -> Option<Instant> {
        while let Some(&Reverse((at, key))) = self.0.peek() {
            match actual(key) {
                Some(real) if real == at => return Some(at),
                Some(real) => {
                    self.0.pop();
                    self.0.push(Reverse((real, key)));
                }
                None => {
                    self.0.pop();
                }
            }
        }
        None
    }

    /// Pop the next live key whose authoritative deadline is `<= now`, lazily
    /// discarding removed keys and advancing postponed entries.
    pub fn pop_due(&mut self, now: Instant, actual: impl Fn(K) -> Option<Instant>) -> Option<K> {
        while let Some(&Reverse((at, key))) = self.0.peek() {
            if at > now {
                return None;
            }
            self.0.pop();
            match actual(key) {
                Some(real) if real <= now => return Some(key),
                Some(real) => self.0.push(Reverse((real, key))),
                None => {}
            }
        }
        None
    }
}

/// Dense `Vec<(K, V)>` paired with a `HashMap<K, usize>` for O(1) upsert,
/// swap-remove, and tight contiguous iteration while retaining backing capacity.
#[derive(Debug)]
pub(crate) struct IndexedMap<K, V> {
    items: Vec<(K, V)>,
    index: HashMap<K, usize>,
}

impl<K, V> Default for IndexedMap<K, V> {
    fn default() -> Self {
        Self {
            items: Vec::new(),
            index: HashMap::new(),
        }
    }
}

impl<K: Copy + Eq + Hash, V> IndexedMap<K, V> {
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn clear(&mut self) {
        self.items.clear();
        self.index.clear();
    }

    pub fn first(&self) -> Option<&(K, V)> {
        self.items.first()
    }

    pub fn iter(&self) -> std::slice::Iter<'_, (K, V)> {
        self.items.iter()
    }

    pub fn upsert(&mut self, key: K, val: V) -> bool {
        if let Some(&idx) = self.index.get(&key) {
            self.items[idx].1 = val;
            false
        } else {
            let idx = self.items.len();
            self.items.push((key, val));
            self.index.insert(key, idx);
            true
        }
    }

    pub fn remove(&mut self, key: &K) -> bool {
        let Some(idx) = self.index.remove(key) else {
            return false;
        };
        self.items.swap_remove(idx);
        if let Some(&(moved_key, _)) = self.items.get(idx) {
            self.index.insert(moved_key, idx);
        }
        true
    }
}
