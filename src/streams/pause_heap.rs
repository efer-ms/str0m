use std::time::Instant;

use crate::rtp_::Ssrc;

/// Flat indexed binary min-heap of `(deadline, slot, ssrc)` for `StreamRx`
/// pause checks. Backing `Vec`s retain capacity so steady-state RTP packet
/// updates perform zero heap allocations and zero hash lookups.
#[derive(Debug, Default)]
pub(super) struct PauseHeap {
    heap: Vec<(Instant, usize, Ssrc)>,
    pos: Vec<usize>,
    free_slots: Vec<usize>,
}

const PAUSE_SLOT_ABSENT: usize = usize::MAX;

impl PauseHeap {
    pub(super) fn alloc_slot(&mut self) -> usize {
        if let Some(slot) = self.free_slots.pop() {
            debug_assert_eq!(self.pos[slot], PAUSE_SLOT_ABSENT);
            return slot;
        }
        let slot = self.pos.len();
        self.pos.push(PAUSE_SLOT_ABSENT);
        slot
    }

    pub(super) fn free_slot(&mut self, slot: usize) {
        self.remove(slot);
        self.free_slots.push(slot);
    }

    pub(super) fn peek(&self) -> Option<Instant> {
        self.heap.first().map(|&(at, _, _)| at)
    }

    pub(super) fn upsert(&mut self, slot: usize, at: Instant, ssrc: Ssrc) {
        let idx = self.pos[slot];
        if idx != PAUSE_SLOT_ABSENT {
            let old = self.heap[idx].0;
            self.heap[idx] = (at, slot, ssrc);
            if at < old {
                self.sift_up(idx);
            } else if at > old {
                self.sift_down(idx);
            }
            return;
        }
        let idx = self.heap.len();
        self.heap.push((at, slot, ssrc));
        self.pos[slot] = idx;
        self.sift_up(idx);
    }

    pub(super) fn pop_due(&mut self, now: Instant) -> Option<Ssrc> {
        let &(at, slot, ssrc) = self.heap.first()?;
        if now < at {
            return None;
        }
        self.remove_at(0);
        debug_assert_eq!(self.pos[slot], PAUSE_SLOT_ABSENT);
        Some(ssrc)
    }

    pub(super) fn update_ssrc(&mut self, slot: usize, new_ssrc: Ssrc) {
        let idx = self.pos[slot];
        if idx != PAUSE_SLOT_ABSENT {
            self.heap[idx].2 = new_ssrc;
        }
    }

    pub(super) fn remove(&mut self, slot: usize) {
        let idx = self.pos[slot];
        if idx != PAUSE_SLOT_ABSENT {
            self.remove_at(idx);
        }
    }

    fn remove_at(&mut self, idx: usize) {
        let (_, removed_slot, _) = self.heap.swap_remove(idx);
        self.pos[removed_slot] = PAUSE_SLOT_ABSENT;
        if idx < self.heap.len() {
            let (moved_at, moved_slot, _) = self.heap[idx];
            self.pos[moved_slot] = idx;
            if idx > 0 && moved_at < self.heap[(idx - 1) / 2].0 {
                self.sift_up(idx);
            } else {
                self.sift_down(idx);
            }
        }
    }

    fn sift_up(&mut self, mut idx: usize) {
        while idx > 0 {
            let parent = (idx - 1) / 2;
            if self.heap[idx].0 >= self.heap[parent].0 {
                break;
            }
            self.swap(idx, parent);
            idx = parent;
        }
    }

    fn sift_down(&mut self, mut idx: usize) {
        let len = self.heap.len();
        loop {
            let left = 2 * idx + 1;
            if left >= len {
                break;
            }
            let right = left + 1;
            let smallest = if right < len && self.heap[right].0 < self.heap[left].0 {
                right
            } else {
                left
            };
            if self.heap[idx].0 <= self.heap[smallest].0 {
                break;
            }
            self.swap(idx, smallest);
            idx = smallest;
        }
    }

    fn swap(&mut self, a: usize, b: usize) {
        self.heap.swap(a, b);
        self.pos[self.heap[a].1] = a;
        self.pos[self.heap[b].1] = b;
    }
}

#[cfg(test)]
mod test {
    use std::collections::BTreeMap;
    use std::time::Duration;

    use super::*;

    #[test]
    fn tracks_updates_removals_rekey_and_slot_reuse() {
        let base = Instant::now();
        let mut heap = PauseHeap::default();
        let s0 = heap.alloc_slot();
        let s1 = heap.alloc_slot();
        let s2 = heap.alloc_slot();

        heap.upsert(s0, base + Duration::from_millis(300), 10.into());
        heap.upsert(s1, base + Duration::from_millis(100), 20.into());
        heap.upsert(s2, base + Duration::from_millis(200), 30.into());
        assert_eq!(heap.peek(), Some(base + Duration::from_millis(100)));

        // Advance earliest stream past the others; next earliest becomes root.
        heap.upsert(s1, base + Duration::from_millis(400), 20.into());
        assert_eq!(heap.peek(), Some(base + Duration::from_millis(200)));

        // Pull s0 earlier than everything and rekey its SSRC.
        heap.upsert(s0, base + Duration::from_millis(50), 10.into());
        heap.update_ssrc(s0, 11.into());
        assert_eq!(heap.peek(), Some(base + Duration::from_millis(50)));
        assert_eq!(heap.pop_due(base + Duration::from_millis(49)), None);
        assert_eq!(
            heap.pop_due(base + Duration::from_millis(50)),
            Some(11.into())
        );

        // Removing a slot frees it for reuse and preserves remaining order.
        heap.free_slot(s2);
        assert_eq!(heap.peek(), Some(base + Duration::from_millis(400)));
        let reused = heap.alloc_slot();
        assert_eq!(reused, s2);
        heap.upsert(reused, base + Duration::from_millis(150), 40.into());
        assert_eq!(
            heap.pop_due(base + Duration::from_millis(200)),
            Some(40.into())
        );
        assert_eq!(
            heap.pop_due(base + Duration::from_millis(500)),
            Some(20.into())
        );
        assert_eq!(heap.peek(), None);
    }

    #[test]
    fn randomized_operations_match_ordered_model() {
        for seed in [0, 1, 42, u64::MAX] {
            let mut rng = fastrand::Rng::with_seed(seed);
            let base = Instant::now();
            let mut heap = PauseHeap::default();
            let mut allocated = Vec::new();
            let mut model = BTreeMap::<(Instant, usize), Ssrc>::new();

            for step in 0..10_000u32 {
                let operation = rng.usize(0..8);
                let allocate = allocated.is_empty() || operation == 0;
                if allocate {
                    allocated.push(heap.alloc_slot());
                    continue;
                }

                let index = rng.usize(0..allocated.len());
                let slot = allocated[index];
                let old = model.keys().find(|(_, s)| *s == slot).copied();
                let ssrc = Ssrc::from(step + 1);
                let at = base + Duration::from_millis(rng.u64(0..32));

                match operation {
                    1..=3 => {
                        if let Some(key) = old {
                            model.remove(&key);
                        }
                        model.insert((at, slot), ssrc);
                        heap.upsert(slot, at, ssrc);
                    }
                    4 => {
                        if let Some(key) = old {
                            model.remove(&key);
                        }
                        heap.remove(slot);
                    }
                    5 => {
                        if let Some(key) = old {
                            model.insert(key, ssrc);
                        }
                        heap.update_ssrc(slot, ssrc);
                    }
                    6 => {
                        if let Some(key) = old {
                            model.remove(&key);
                        }
                        heap.free_slot(slot);
                        allocated.swap_remove(index);
                    }
                    7 => {
                        let due = model.first_key_value().filter(|((t, _), _)| *t <= at);
                        let earliest = due.map(|((t, _), _)| *t);
                        let popped = heap.pop_due(at);
                        match (earliest, popped) {
                            (Some(earliest), Some(ssrc)) => {
                                // Equal deadlines have no prescribed SSRC ordering.
                                let key = model
                                    .iter()
                                    .find(|(_, s)| **s == ssrc)
                                    .map(|(key, _)| *key)
                                    .unwrap();
                                assert_eq!(key.0, earliest);
                                model.remove(&key);
                            }
                            (None, None) => {}
                            result => panic!("seed {seed}, step {step}: {result:?}"),
                        }
                    }
                    _ => unreachable!(),
                }

                assert_eq!(
                    heap.peek(),
                    model.first_key_value().map(|((at, _), _)| *at),
                    "seed {seed}, step {step}"
                );
                let actual: BTreeMap<_, _> = heap
                    .heap
                    .iter()
                    .map(|&(at, slot, ssrc)| ((at, slot), ssrc))
                    .collect();
                assert_eq!(actual, model, "seed {seed}, step {step}");
                for (index, &(_, slot, _)) in heap.heap.iter().enumerate() {
                    assert_eq!(heap.pos[slot], index);
                }
            }

            while let Some(ssrc) = heap.pop_due(base + Duration::from_secs(1)) {
                let earliest = model.first_key_value().unwrap().0.0;
                let key = model
                    .iter()
                    .find(|(_, s)| **s == ssrc)
                    .map(|(key, _)| *key)
                    .unwrap();
                assert_eq!(key.0, earliest);
                model.remove(&key);
            }
            assert!(model.is_empty());
        }
    }

    #[test]
    fn steady_state_updates_retain_backing_storage() {
        let base = Instant::now();
        let mut heap = PauseHeap::default();
        let slots: Vec<_> = (0..32).map(|_| heap.alloc_slot()).collect();
        for &slot in &slots {
            heap.upsert(slot, base, (slot as u32 + 1).into());
        }
        let storage = (heap.heap.as_ptr(), heap.pos.as_ptr());
        let capacities = (heap.heap.capacity(), heap.pos.capacity());

        for step in 0..1_000 {
            let slot = slots[step % slots.len()];
            heap.remove(slot);
            heap.upsert(slot, base + Duration::from_millis(step as u64), 1.into());
            assert_eq!(storage, (heap.heap.as_ptr(), heap.pos.as_ptr()));
            assert_eq!(capacities, (heap.heap.capacity(), heap.pos.capacity()));
        }
    }
}
