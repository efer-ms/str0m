use std::collections::{HashSet, VecDeque};

#[derive(Default)]
pub(super) struct PendingStreams {
    queue: VecDeque<u16>,
    members: HashSet<u16>,
}

impl PendingStreams {
    pub(super) fn push_back(&mut self, id: u16) {
        if self.members.insert(id) {
            self.queue.push_back(id);
        }
    }

    pub(super) fn pop_front(&mut self) -> Option<u16> {
        let id = self.queue.pop_front()?;
        self.members.remove(&id);
        Some(id)
    }

    pub(super) fn remove(&mut self, id: u16) {
        if self.members.remove(&id) {
            self.queue.retain(|&queued| queued != id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_streams_preserve_order_across_requeue_and_reuse() {
        let mut pending = PendingStreams::default();
        pending.push_back(1);
        pending.push_back(2);
        pending.push_back(1);
        pending.push_back(3);
        assert_eq!(pending.pop_front(), Some(1));
        pending.push_back(1);
        pending.remove(2);
        pending.push_back(2);
        assert_eq!(pending.pop_front(), Some(3));
        assert_eq!(pending.pop_front(), Some(1));
        assert_eq!(pending.pop_front(), Some(2));
        assert_eq!(pending.pop_front(), None);
    }
}
