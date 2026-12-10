//! Wiping secrets from memory when they are freed.
//!
//! A freed `String` keeps its bytes in the heap until something else reuses the memory, so a recovery password
//! or device key could later turn up in a crash dump or a page of swap. These helpers overwrite the whole
//! allocation (its capacity, not only its length) with writes the compiler may not remove, then empty the value.

use zeroize::Zeroize;

/// Overwrites the text and the rest of its allocation with zeros, then leaves the string empty. The allocation
/// itself is kept, so the string can be reused or dropped as usual.
pub fn wipe_string(value: &mut String) {
    value.zeroize();
}

/// Overwrites the bytes and the rest of the allocation with zeros, then leaves the vector empty.
pub fn wipe_bytes(value: &mut Vec<u8>) {
    value.zeroize();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wipe_string_empties_the_value_and_keeps_it_usable() {
        let mut s = String::with_capacity(64);
        s.push_str("1234-5678-secret");
        wipe_string(&mut s);
        assert!(s.is_empty());
        s.push_str("again");
        assert_eq!(s, "again");
    }

    #[test]
    fn wipe_bytes_overwrites_the_whole_allocation() {
        let mut v = b"secret bytes".to_vec();
        v.reserve(32);
        let capacity = v.capacity();
        let ptr = v.as_ptr();
        wipe_bytes(&mut v);
        assert!(v.is_empty());
        assert_eq!(
            v.capacity(),
            capacity,
            "the allocation is kept, so the zeros are still readable"
        );
        // SAFETY: the vector still owns `capacity` bytes at `ptr`; zeroize wrote every one of them.
        let raw = unsafe { std::slice::from_raw_parts(ptr, capacity) };
        assert!(raw.iter().all(|b| *b == 0));
    }

    #[test]
    fn wiping_empty_values_is_harmless() {
        let mut s = String::new();
        wipe_string(&mut s);
        let mut v = Vec::new();
        wipe_bytes(&mut v);
        assert!(s.is_empty() && v.is_empty());
    }
}
