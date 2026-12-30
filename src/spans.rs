//! Networks as ranges of numbers, sorted, with everything that overlaps or touches made one. IPv6 ones are the numbers of their /64 networks.

use crate::address::{number, range};

#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Spans(pub Vec<(u64, u64)>);

impl Spans {
    pub fn joined(mut rows: Vec<(u64, u64)>) -> Self {
        rows.sort_unstable();
        let mut out: Vec<(u64, u64)> = Vec::new();
        for (first, last) in rows {
            match out.last_mut() {
                Some(before) if first <= before.1.saturating_add(1) => before.1 = before.1.max(last),
                _ => out.push((first, last)),
            }
        }
        out.shrink_to_fit();
        Self(out)
    }

    pub fn has(&self, number: u64) -> bool {
        let after = self.0.partition_point(|&(first, _)| first <= number);
        after > 0 && number <= self.0[after - 1].1
    }

    /// How many addresses, for IPv4 ones.
    pub fn addresses(&self) -> u64 {
        self.0.iter().map(|(first, last)| last - first + 1).sum()
    }
}

/// The two of a list: IPv4 and IPv6.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Both {
    pub four: Spans,
    pub six: Spans,
}

impl Both {
    pub fn of(&self, four: bool) -> &Spans {
        if four {
            &self.four
        } else {
            &self.six
        }
    }

    pub fn len(&self) -> usize {
        self.four.0.len() + self.six.0.len()
    }
}

/// Two piles that ranges are put on.
#[derive(Default)]
pub(crate) struct Piles {
    pub four: Vec<(u64, u64)>,
    pub six: Vec<(u64, u64)>,
}

impl Piles {
    /// Addresses and networks. What isn't one is left out.
    pub fn of<T: AsRef<str>>(networks: impl IntoIterator<Item = T>) -> Self {
        let mut piles = Self::default();
        for (first, last) in networks.into_iter().filter_map(|text| range(text.as_ref())) {
            (if first.is_ipv4() { &mut piles.four } else { &mut piles.six }).push((number(first), number(last)));
        }
        piles
    }

    pub fn add(&mut self, both: Both) {
        self.four.extend(both.four.0);
        self.six.extend(both.six.0);
    }

    pub fn joined(self) -> Both {
        Both { four: Spans::joined(self.four), six: Spans::joined(self.six) }
    }
}
