//! Out-of-order range tracker (offsets relative to RCV.NXT).

/// Up to `N` disjoint, non-adjacent byte ranges `[start, end)`, sorted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Assembler<const N: usize> {
    ranges: [(u16, u16); N],
    count: u8,
}

impl<const N: usize> Assembler<N> {
    pub(crate) const fn new() -> Self {
        Self {
            ranges: [(0, 0); N],
            count: 0,
        }
    }

    pub(crate) fn clear(&mut self) {
        self.count = 0;
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.count == 0
    }

    fn live(&self) -> &[(u16, u16)] {
        self.ranges.get(..usize::from(self.count)).unwrap_or(&[])
    }

    /// Record `[start, end)`; merges with neighbours. Returns false (and
    /// changes nothing) if a new range is needed and all slots are used.
    pub(crate) fn add(&mut self, start: u16, end: u16) -> bool {
        if start >= end {
            return true;
        }
        let (mut s, mut e) = (start, end);
        let mut out = [(0u16, 0u16); N];
        let mut n = 0usize;
        let mut placed = false;
        for &(a, b) in self.live() {
            if b < s {
                if !put(&mut out, &mut n, (a, b)) {
                    return false;
                }
            } else if a > e {
                if !placed {
                    if !put(&mut out, &mut n, (s, e)) {
                        return false;
                    }
                    placed = true;
                }
                if !put(&mut out, &mut n, (a, b)) {
                    return false;
                }
            } else {
                s = s.min(a);
                e = e.max(b);
            }
        }
        if !placed && !put(&mut out, &mut n, (s, e)) {
            return false;
        }
        self.ranges = out;
        self.count = n as u8;
        true
    }

    /// Length of the range starting at offset 0, if any.
    pub(crate) fn front(&self) -> u16 {
        match self.live().first() {
            Some(&(0, e)) => e,
            _ => 0,
        }
    }

    /// RCV.NXT advanced by `n`: shift and trim.
    pub(crate) fn advance(&mut self, n: u16) {
        let mut out = [(0u16, 0u16); N];
        let mut k = 0usize;
        for &(a, b) in self.live() {
            if b > n {
                let _ = put(&mut out, &mut k, (a.saturating_sub(n), b.saturating_sub(n)));
            }
        }
        self.ranges = out;
        self.count = k as u8;
    }
}

fn put<const N: usize>(out: &mut [(u16, u16); N], n: &mut usize, r: (u16, u16)) -> bool {
    match out.get_mut(*n) {
        Some(slot) => {
            *slot = r;
            *n = n.saturating_add(1);
            true
        }
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_and_shift() {
        let mut a: Assembler<2> = Assembler::new();
        assert!(a.add(10, 20));
        assert!(a.add(30, 40));
        assert!(!a.add(50, 60), "third disjoint range does not fit");
        assert!(a.add(20, 30), "bridging merges into one");
        assert_eq!(a.live(), &[(10, 40)]);
        assert!(a.add(0, 5));
        assert_eq!(a.front(), 5);
        a.advance(5);
        assert_eq!(a.live(), &[(5, 35)]);
        assert!(a.add(0, 7));
        assert_eq!(a.front(), 35);
        a.advance(35);
        assert!(a.is_empty());
        assert!(a.add(3, 3));
        let mut z: Assembler<0> = Assembler::new();
        assert!(!z.add(1, 2));
    }
}
