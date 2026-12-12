use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::VecDeque;

/// Event body carried as the payload of a `kind: event` frame.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Event {
    pub epoch: u64,
    pub seq: u64,
    pub data: Value,
}

/// The subscriber cannot be caught up: fetch a fresh snapshot, then resume
/// from (`epoch`, `seq`). Delivery is at-least-once-or-gap, never exactly-once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gap {
    pub epoch: u64,
    pub seq: u64,
}

/// Bounded publisher-side log. `epoch` changes when the publisher restarts
/// (sequence numbers restart at 1 in a new epoch).
pub struct EventLog {
    epoch: u64,
    last_seq: u64,
    cap: usize,
    events: VecDeque<Event>,
}

impl EventLog {
    pub fn new(epoch: u64, cap: usize) -> Self {
        EventLog {
            epoch,
            last_seq: 0,
            cap: cap.max(1),
            events: VecDeque::new(),
        }
    }

    pub fn push(&mut self, data: Value) -> Event {
        self.last_seq += 1;
        let ev = Event {
            epoch: self.epoch,
            seq: self.last_seq,
            data,
        };
        if self.events.len() == self.cap {
            self.events.pop_front();
        }
        self.events.push_back(ev.clone());
        ev
    }

    /// Where a fresh snapshot is current as of.
    pub fn head(&self) -> Cursor {
        Cursor {
            epoch: self.epoch,
            seq: self.last_seq,
        }
    }

    /// Events after `cursor`, or a Gap if they were dropped or the epoch differs.
    pub fn since(&self, cursor: Cursor) -> Result<Vec<Event>, Gap> {
        let gap = Gap {
            epoch: self.epoch,
            seq: self.last_seq,
        };
        if cursor.epoch != self.epoch || cursor.seq > self.last_seq {
            return Err(gap);
        }
        let oldest = self.events.front().map_or(self.last_seq + 1, |e| e.seq);
        if cursor.seq + 1 < oldest {
            return Err(gap);
        }
        Ok(self
            .events
            .iter()
            .filter(|e| e.seq > cursor.seq)
            .cloned()
            .collect())
    }
}

/// Subscriber-side position; `apply` demands strictly contiguous sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cursor {
    pub epoch: u64,
    pub seq: u64,
}

impl Cursor {
    pub fn apply(&mut self, ev: &Event) -> Result<(), Gap> {
        if ev.epoch != self.epoch || ev.seq != self.seq + 1 {
            return Err(Gap {
                epoch: ev.epoch,
                seq: ev.seq,
            });
        }
        self.seq = ev.seq;
        Ok(())
    }
}
