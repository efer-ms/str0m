use std::collections::HashMap;
use std::ops::Deref;

use super::{ChannelAllocation, ChannelConfig, ChannelId};

/// Only expose read-only slice access so mutations keep both indexes and counts in sync.
#[derive(Debug, Default)]
pub(super) struct Allocations {
    entries: Vec<ChannelAllocation>,
    by_channel_id: HashMap<ChannelId, usize>,
    by_stream_id: HashMap<u16, usize>,
    unallocated: usize,
    unopened: usize,
}

impl Deref for Allocations {
    type Target = [ChannelAllocation];

    fn deref(&self) -> &Self::Target {
        &self.entries
    }
}

impl Allocations {
    pub(super) fn push(&mut self, allocation: ChannelAllocation) {
        let idx = self.entries.len();
        self.by_channel_id.insert(allocation.id, idx);
        if let Some(stream_id) = allocation.sctp_stream_id {
            self.by_stream_id.insert(stream_id, idx);
            self.unopened += usize::from(allocation.config.is_some());
        } else {
            self.unallocated += 1;
        }
        self.entries.push(allocation);
    }

    pub(super) fn confirm(&mut self, id: ChannelId, config: ChannelConfig) {
        let idx = self
            .by_channel_id
            .get(&id)
            .expect("Entry for issued channel id");
        let a = &mut self.entries[*idx];
        if a.sctp_stream_id.is_some() && a.config.is_none() {
            self.unopened += 1;
        }
        a.config = Some(config);
    }

    pub(super) fn by_stream_id(&self, id: u16) -> Option<&ChannelAllocation> {
        self.by_stream_id.get(&id).map(|&idx| &self.entries[idx])
    }

    pub(super) fn by_channel_id(&self, id: ChannelId) -> Option<&ChannelAllocation> {
        self.by_channel_id.get(&id).map(|&idx| &self.entries[idx])
    }

    pub(super) fn has_unallocated(&self) -> bool {
        self.unallocated > 0
    }

    pub(super) fn has_unopened(&self) -> bool {
        self.unopened > 0
    }

    pub(super) fn assign_stream_id(&mut self, idx: usize, stream_id: u16) {
        let a = &mut self.entries[idx];
        a.sctp_stream_id = Some(stream_id);
        self.by_stream_id.insert(stream_id, idx);
        self.unallocated -= 1;
        self.unopened += usize::from(a.config.is_some());
    }

    pub(super) fn take_unopened(
        &mut self,
    ) -> impl Iterator<Item = (ChannelId, u16, ChannelConfig)> {
        let count = self.unopened;
        self.entries
            .iter_mut()
            .filter_map(|a| {
                // A negotiated channel waiting for a reset must keep its config until it has an ID.
                let stream_id = a.sctp_stream_id?;
                let config = a.config.take()?;
                self.unopened -= 1;
                Some((a.id, stream_id, config))
            })
            .take(count)
    }

    pub(super) fn remove(&mut self, id: ChannelId) -> Option<ChannelAllocation> {
        let idx = self.by_channel_id.remove(&id)?;
        let removed = self.entries.swap_remove(idx);
        if let Some(stream_id) = removed.sctp_stream_id {
            self.by_stream_id.remove(&stream_id);
            self.unopened -= usize::from(removed.config.is_some());
        } else {
            self.unallocated -= 1;
        }

        if let Some(moved) = self.entries.get(idx) {
            self.by_channel_id.insert(moved.id, idx);
            if let Some(stream_id) = moved.sctp_stream_id {
                self.by_stream_id.insert(stream_id, idx);
            }
        }
        Some(removed)
    }
}
