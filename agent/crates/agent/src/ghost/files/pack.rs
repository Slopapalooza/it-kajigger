//! How a finished disk space scan is written to a file (`saved.rs`): numbers as short as they are, and texts with
//! their length before them. Whatever the bytes are, reading them comes to an end: a length is never more than what is
//! left, and anything that does not fit is `None`.

use super::usage::Usage;

/// Bytes a [`Usage`] takes at least.
pub const USAGE: usize = 5;

#[derive(Default)]
pub struct Writer(pub Vec<u8>);

impl Writer {
    /// Seven bits to a byte, the lowest first: most numbers of a scan are small.
    pub fn number(&mut self, mut n: u64) {
        while n >= 0x80 {
            self.0.push(n as u8 | 0x80);
            n >>= 7;
        }
        self.0.push(n as u8);
    }

    /// A number that is as likely to be large as small, such as a file's ID: always eight bytes.
    pub fn id(&mut self, n: u64) {
        self.0.extend(n.to_le_bytes());
    }

    pub fn text(&mut self, s: &str) {
        self.number(s.len() as u64);
        self.0.extend(s.as_bytes());
    }

    pub fn usage(&mut self, u: &Usage) {
        for n in [u.allocated, u.size, u.files, u.folders, u.links] {
            self.number(n);
        }
    }
}

pub struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(taken)
    }

    pub fn number(&mut self) -> Option<u64> {
        let mut n = 0;
        for shift in (0..64).step_by(7) {
            let byte = self.take(1)?[0];
            let part = u64::from(byte & 0x7f);
            if part << shift >> shift != part {
                return None; // more than 64 bits
            }
            n |= part << shift;
            if byte < 0x80 {
                return Some(n);
            }
        }
        None
    }

    /// A number that has to be below `end`.
    pub fn below(&mut self, end: usize) -> Option<u32> {
        let n = self.number()?;
        (n < end as u64).then(|| u32::try_from(n).ok()).flatten()
    }

    pub fn id(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }

    /// How many entries follow, of at least `each` bytes: never more than there is room for, so space can be set aside
    /// for them.
    pub fn count(&mut self, each: usize) -> Option<usize> {
        let n = usize::try_from(self.number()?).ok()?;
        (n <= self.0.len() / each).then_some(n)
    }

    pub fn text(&mut self) -> Option<&'a str> {
        let len = self.count(1)?;
        std::str::from_utf8(self.take(len)?).ok()
    }

    pub fn usage(&mut self) -> Option<Usage> {
        Some(Usage {
            allocated: self.number()?,
            size: self.number()?,
            files: self.number()?,
            folders: self.number()?,
            links: self.number()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_was_written_reads_the_same() {
        let u = Usage { allocated: u64::MAX, size: 1 << 40, files: 127, folders: 128, links: 0 };
        let mut w = Writer::default();
        for n in [0, 1, 127, 128, 16_383, 16_384, u64::MAX] {
            w.number(n);
        }
        w.id(0x0123_4567_89ab_cdef);
        w.text("Ünïcode \u{1f4be}");
        w.text("");
        w.usage(&u);
        let mut r = Reader(&w.0);
        for n in [0, 1, 127, 128, 16_383, 16_384, u64::MAX] {
            assert_eq!(r.number(), Some(n));
        }
        assert_eq!(r.id(), Some(0x0123_4567_89ab_cdef));
        assert_eq!(r.text(), Some("Ünïcode \u{1f4be}"));
        assert_eq!(r.text(), Some(""));
        assert_eq!(r.usage(), Some(u));
        assert!(r.0.is_empty());
        assert_eq!((r.number(), r.id(), r.text()), (None, None, None));
    }

    #[test]
    fn what_does_not_fit_is_refused() {
        assert_eq!(Reader(&[0xff; 9]).number(), None, "cut off");
        assert_eq!(Reader(&[0xff; 20]).number(), None, "no end");
        assert_eq!(Reader(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02]).number(), None, "65 bits");
        assert_eq!(Reader(&[5, b'a', b'b']).text(), None, "longer than what is there");
        assert_eq!(Reader(&[2, 0xc3, 0x28]).text(), None, "not text");
        assert_eq!(Reader(&[4, 0, 0, 0]).count(1), None);
        assert_eq!(Reader(&[3, 0, 0, 0]).count(1), Some(3));
        assert_eq!(Reader(&[3, 0, 0, 0]).count(2), None);
        assert_eq!(Reader(&[7]).below(7), None);
        assert_eq!(Reader(&[6]).below(7), Some(6));
    }
}
