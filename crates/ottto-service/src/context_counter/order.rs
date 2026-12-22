//! The items of one open window in prompt order, and the walk that puts a
//! request's input token types on them by position. An item is known here
//! only as a row number. Imports `std` and `serde` only, like its parent.

use serde::{Deserialize, Serialize};
use std::mem::size_of;

/// How one prompt was charged, from its front: cache read, cache write
/// (1 hour), cache write (5 minutes), input. A provider charges a prompt in
/// this order, so the numbers also say which part of the prompt each covers.
pub(crate) type InputTypes = [u64; 4];

/// Runs of tokens in prompt order: row number and tokens. Neighbouring runs
/// of one row are kept as one.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub(super) struct Order(Vec<(u32, u64)>);

impl Order {
    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(super) fn total(&self) -> u64 {
        let tokens = self.0.iter().map(|run| run.1);
        tokens.fold(0, u64::saturating_add)
    }

    /// `tokens` of `row` enter at the end of the prompt.
    pub(super) fn push(&mut self, row: usize, tokens: u64) {
        let Ok(row) = u32::try_from(row) else {
            return;
        };
        if tokens == 0 {
            return;
        }
        match self.0.last_mut() {
            Some((last, held)) if *last == row => *held = held.saturating_add(tokens),
            _ => self.0.push((row, tokens)),
        }
    }

    /// Keeps the first `tokens` of the prompt and forgets what came after.
    pub(super) fn keep_front(&mut self, tokens: u64) {
        let mut left = tokens;
        let mut runs = 0;
        for run in &mut self.0 {
            if left == 0 {
                break;
            }
            run.1 = run.1.min(left);
            left -= run.1;
            runs += 1;
        }
        self.0.truncate(runs);
    }

    /// Tokens the order is short of `total`. A longer order is cut to it.
    pub(super) fn short_of(&mut self, total: u64) -> u64 {
        let held = self.total();
        if held > total {
            self.keep_front(total);
        }
        total.saturating_sub(held)
    }

    /// What the prompt starts with: its row and tokens.
    pub(super) fn front(&self) -> Option<(usize, u64)> {
        self.0.first().map(|&(row, tokens)| (row as usize, tokens))
    }

    /// Calls `add(row, type, tokens)` for every piece of the prompt, in
    /// order, where `type` indexes `types`. The pieces of one type add up to
    /// its number when the order holds the whole prompt.
    pub(super) fn walk(&self, types: InputTypes, mut add: impl FnMut(usize, usize, u64)) {
        let mut kind = 0;
        let mut left = types[0];
        for &(row, tokens) in &self.0 {
            let mut tokens = tokens;
            while tokens > 0 {
                while left == 0 {
                    kind += 1;
                    match types.get(kind) {
                        Some(next) => left = *next,
                        None => return,
                    }
                }
                let piece = tokens.min(left);
                add(row as usize, kind, piece);
                tokens -= piece;
                left -= piece;
            }
        }
    }

    pub(super) fn heap_bytes(&self) -> usize {
        self.0.capacity() * size_of::<(u32, u64)>()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn walked(order: &Order, types: InputTypes) -> Vec<(usize, usize, u64)> {
        let mut pieces = Vec::new();
        order.walk(types, |row, kind, tokens| pieces.push((row, kind, tokens)));
        pieces
    }

    #[test]
    fn a_prompt_is_charged_from_its_front_in_type_order() {
        let mut order = Order::default();
        order.push(0, 100);
        order.push(1, 40);
        order.push(1, 10);
        order.push(2, 30);
        order.push(0, 20);
        assert_eq!(order.0, [(0, 100), (1, 50), (2, 30), (0, 20)]);
        // Read 120, written for an hour 0, for five minutes 70, input 10.
        assert_eq!(
            walked(&order, [120, 0, 70, 10]),
            [
                (0, 0, 100),
                (1, 0, 20),
                (1, 2, 30),
                (2, 2, 30),
                (0, 2, 10),
                (0, 3, 10),
            ]
        );
        // Every token of every type lands once.
        for types in [
            [200, 0, 0, 0],
            [0, 0, 0, 200],
            [1, 2, 3, 194],
            [0, 199, 0, 1],
        ] {
            let mut sums = [0; 4];
            for (_, kind, tokens) in walked(&order, types) {
                sums[kind] += tokens;
            }
            assert_eq!(sums, types);
        }
    }

    #[test]
    fn a_request_larger_or_smaller_than_the_order_never_panics() {
        let mut order = Order::default();
        assert_eq!(walked(&order, [5, 0, 0, 5]), []);
        order.push(3, 10);
        assert_eq!(walked(&order, [4, 0, 0, 2]), [(3, 0, 4), (3, 3, 2)]);
        assert_eq!(walked(&order, [8, 8, 8, 8]), [(3, 0, 8), (3, 1, 2)]);
        assert_eq!(walked(&order, [0; 4]), []);
    }

    #[test]
    fn the_front_is_kept_and_the_rest_forgotten() {
        let mut order = Order::default();
        order.push(0, 100);
        order.push(1, 50);
        order.push(2, 30);
        assert_eq!(order.short_of(180), 0);
        assert_eq!(order.short_of(200), 20);
        order.keep_front(120);
        assert_eq!(order.0, [(0, 100), (1, 20)]);
        assert_eq!(order.short_of(110), 0);
        assert_eq!(order.0, [(0, 100), (1, 10)]);
        order.keep_front(0);
        assert!(order.is_empty());
        assert_eq!(order.short_of(7), 7);
    }

    #[test]
    fn it_is_saved_as_a_plain_list() {
        let mut order = Order::default();
        order.push(2, 9);
        let saved = serde_json::to_string(&order).unwrap();
        assert_eq!(saved, "[[2,9]]");
        assert_eq!(serde_json::from_str::<Order>(&saved).unwrap(), order);
    }
}
