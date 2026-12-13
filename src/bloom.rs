//! Bloom filter front-end for the dedup pipeline.
//!
//! Correctness invariant: the filter must be a superset of seen_certs at all
//! times. A negative test then PROVES the key is novel - it can be inserted
//! without any ClickHouse lookup, eliminating the random spindle reads that
//! saturate the array. False positives cost only a wasted lookup; there is
//! no false-drop path. Keys are never removed: TTL expiry of seen_certs rows
//! causes only harmless FP drift (a rare extra lookup).
//!
//! Sizing: 8 bits/key, k=6 - ~2.1% FP at capacity. Keys are uniform md5s, so
//! positions derive directly from key bytes via Kirsch-Mitzenmacher double
//! hashing; no rehashing cost.

use std::sync::atomic::{AtomicU64, Ordering};

pub const BITS_PER_KEY: u64 = 8;
pub const K: usize = 6;
pub const DEFAULT_CAPACITY_KEYS: u64 = 11_500_000_000;
pub const SNAPSHOT_MAGIC: &[u8; 8] = b"CHBLOOM1";
pub const SNAPSHOT_HEADER: usize = 40; // magic + nbits + inserted + timestamp + flags
pub const FLAG_COMPLETE: u64 = 1; // backfill finished - read-side may activate

pub struct Bloom {
    bits: Vec<AtomicU64>,
    nbits: u64,
    inserted: AtomicU64,
}

impl Bloom {
    /// Allocate a zeroed bitset sized for `capacity_keys` at BITS_PER_KEY.
    /// Returns None if the allocation fails - ingestion must never crash
    /// over an optimization.
    pub fn new(capacity_keys: u64) -> Option<Bloom> {
        let nbits = capacity_keys.saturating_mul(BITS_PER_KEY);
        let words = nbits.div_ceil(64) as usize;
        let mut v: Vec<AtomicU64> = Vec::new();
        if v.try_reserve_exact(words).is_err() {
            return None;
        }
        // Touch every page now: fail fast on overcommit and avoid a soft
        // page-fault storm once the hot path is live.
        v.resize_with(words, || AtomicU64::new(0));
        Some(Bloom {
            bits: v,
            nbits,
            inserted: AtomicU64::new(0),
        })
    }

    pub fn nbits(&self) -> u64 {
        self.nbits
    }

    pub fn inserted(&self) -> u64 {
        self.inserted.load(Ordering::Relaxed)
    }

    /// Approximate FP rate at current fill (standard bloom approximation).
    pub fn fp_rate(&self) -> f64 {
        let n = self.inserted() as f64;
        if n == 0.0 {
            return 0.0;
        }
        let x = -(K as f64) * n / (self.nbits as f64);
        (1.0 - x.exp()).powi(K as i32)
    }

    #[inline]
    fn positions(key: &[u8; 16], nbits: u64) -> [u64; K] {
        let h1 = u64::from_le_bytes(key[0..8].try_into().unwrap());
        let mut h2 = u64::from_le_bytes(key[8..16].try_into().unwrap());
        h2 |= 1; // odd step: full period over the bit range
        let mut out = [0u64; K];
        let mut x = h1;
        for p in out.iter_mut() {
            *p = x % nbits;
            x = x.wrapping_add(h2);
        }
        out
    }

    #[inline]
    pub fn insert(&self, key: &[u8; 16]) {
        for pos in Self::positions(key, self.nbits) {
            let word = &self.bits[(pos / 64) as usize];
            word.fetch_or(1u64 << (pos % 64), Ordering::Relaxed);
        }
        self.inserted.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn test(&self, key: &[u8; 16]) -> bool {
        for pos in Self::positions(key, self.nbits) {
            let word = &self.bits[(pos / 64) as usize];
            if word.load(Ordering::Relaxed) & (1u64 << (pos % 64)) == 0 {
                return false;
            }
        }
        true
    }

    /// Serialize: header (magic, nbits, inserted, unix ts, flags) + LE words.
    pub fn snapshot_bytes(&self, unix_ts: u64, complete: bool) -> Vec<u8> {
        let mut out = Vec::with_capacity(SNAPSHOT_HEADER + self.bits.len() * 8);
        out.extend_from_slice(SNAPSHOT_MAGIC);
        out.extend_from_slice(&self.nbits.to_le_bytes());
        out.extend_from_slice(&self.inserted().to_le_bytes());
        out.extend_from_slice(&unix_ts.to_le_bytes());
        out.extend_from_slice(&(if complete { FLAG_COMPLETE } else { 0 }).to_le_bytes());
        for w in &self.bits {
            out.extend_from_slice(&w.load(Ordering::Relaxed).to_le_bytes());
        }
        out
    }

    /// Stream the snapshot to a writer without copying the bitset: the
    /// naive serialize-then-write transiently doubles the 6GB footprint,
    /// which is exactly what OOM-killed shutdown writes on this host.
    pub fn write_snapshot_streaming<W: std::io::Write>(
        &self,
        mut w: W,
        unix_ts: u64,
        complete: bool,
    ) -> std::io::Result<()> {
        w.write_all(SNAPSHOT_MAGIC)?;
        w.write_all(&self.nbits.to_le_bytes())?;
        w.write_all(&self.inserted().to_le_bytes())?;
        w.write_all(&unix_ts.to_le_bytes())?;
        w.write_all(&(if complete { FLAG_COMPLETE } else { 0 }).to_le_bytes())?;
        // chunk the word serialization: 1MB staging buffer instead of 6GB copy
        let mut buf = Vec::with_capacity(131072 * 8);
        for chunk in self.bits.chunks(131072) {
            buf.clear();
            for word in chunk {
                buf.extend_from_slice(&word.load(Ordering::Relaxed).to_le_bytes());
            }
            w.write_all(&buf)?;
        }
        w.flush()
    }

    /// Read just the header flags of a snapshot file - used to never let an
    /// incomplete state overwrite a complete one on disk.
    pub fn probe_snapshot_complete(data: &[u8], expected_nbits: u64) -> Option<bool> {
        if data.len() < SNAPSHOT_HEADER || &data[0..8] != SNAPSHOT_MAGIC {
            return None;
        }
        let nbits = u64::from_le_bytes(data[8..16].try_into().ok()?);
        if nbits != expected_nbits {
            return None;
        }
        let flags = u64::from_le_bytes(data[32..40].try_into().ok()?);
        Some(flags & FLAG_COMPLETE != 0)
    }

    /// Parse a snapshot. nbits must match the running configuration exactly -
    /// positions depend on it, so a resized filter must be rebuilt.
    pub fn parse_snapshot(data: &[u8], expected_nbits: u64) -> Option<(Vec<u64>, u64, u64, bool)> {
        if data.len() < SNAPSHOT_HEADER || &data[0..8] != SNAPSHOT_MAGIC {
            return None;
        }
        let nbits = u64::from_le_bytes(data[8..16].try_into().ok()?);
        let inserted = u64::from_le_bytes(data[16..24].try_into().ok()?);
        let ts = u64::from_le_bytes(data[24..32].try_into().ok()?);
        let flags = u64::from_le_bytes(data[32..40].try_into().ok()?);
        if nbits != expected_nbits {
            return None;
        }
        let words_len = nbits.div_ceil(64) as usize;
        if data.len() != SNAPSHOT_HEADER + words_len * 8 {
            return None;
        }
        let mut words = Vec::with_capacity(words_len);
        for i in 0..words_len {
            let off = SNAPSHOT_HEADER + i * 8;
            words.push(u64::from_le_bytes(data[off..off + 8].try_into().ok()?));
        }
        Some((words, inserted, ts, flags & FLAG_COMPLETE != 0))
    }

    /// OR a single word into the bitset - used by the streaming merge.
    #[inline]
    pub fn or_word(&self, idx: usize, w: u64) {
        self.bits[idx].fetch_or(w, Ordering::Relaxed);
    }

    /// Merge snapshot words into the live bitset with OR semantics.
    /// Bits only ever transition 0->1 in a bloom filter, so union-merge is
    /// safe against concurrent hook inserts during the load - a plain store
    /// could erase bits set meanwhile and break the superset invariant.
    pub fn load_words(&self, words: &[u64], inserted: u64) {
        for (dst, src) in self.bits.iter().zip(words.iter()) {
            dst.fetch_or(*src, Ordering::Relaxed);
        }
        self.inserted.fetch_max(inserted, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u64) -> [u8; 16] {
        // deterministic pseudo-random keys, similar in spirit to md5 output
        let mut k = [0u8; 16];
        let mut x = seed.wrapping_mul(0x9E3779B97F4A7C15) | 1;
        for chunk in k.chunks_mut(8) {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            chunk.copy_from_slice(&x.to_le_bytes());
        }
        k
    }

    #[test]
    fn roundtrip_no_false_negatives() {
        let b = Bloom::new(1_000_000).unwrap();
        for i in 0..10_000u64 {
            let k = key(i);
            b.insert(&k);
            assert!(b.test(&k), "inserted key must test positive");
        }
    }

    #[test]
    fn fp_rate_near_theory() {
        // fill to half capacity: FP should be well under 1%
        let cap = 200_000u64;
        let b = Bloom::new(cap).unwrap();
        for i in 0..cap / 2 {
            b.insert(&key(i));
        }
        let mut fps = 0u64;
        let trials = 100_000u64;
        for i in cap..cap + trials {
            if b.test(&key(i)) {
                fps += 1;
            }
        }
        let measured = fps as f64 / trials as f64;
        assert!(
            measured < 0.01,
            "half-full filter should be well under 1% FP, got {measured}"
        );
        assert!(measured > 0.0, "some FPs expected - filter is not exact");
    }

    #[test]
    fn snapshot_roundtrip() {
        let b = Bloom::new(1_000_000).unwrap();
        for i in 0..1000u64 {
            b.insert(&key(i));
        }
        let snap = b.snapshot_bytes(1234567890, true);
        let (words, inserted, ts, complete) =
            Bloom::parse_snapshot(&snap, b.nbits()).expect("snapshot must parse");
        assert_eq!(ts, 1234567890);
        assert!(complete);
        assert_eq!(inserted, 1000);
        let b2 = Bloom::new(1_000_000).unwrap();
        b2.load_words(&words, inserted);
        for i in 0..1000u64 {
            assert!(b2.test(&key(i)), "restored filter must contain all keys");
        }
        assert!(
            !b2.test(&key(999_999)),
            "restored filter must not contain strangers"
        );
    }

    #[test]
    fn snapshot_rejects_wrong_size_and_garbage() {
        let b = Bloom::new(1_000_000).unwrap();
        let snap = b.snapshot_bytes(0, false);
        assert!(Bloom::parse_snapshot(&snap, b.nbits() + 64).is_none());
        assert!(Bloom::parse_snapshot(&snap[..40], b.nbits()).is_none());
        let mut bad = snap.clone();
        bad[0] = b'X';
        assert!(Bloom::parse_snapshot(&bad, b.nbits()).is_none());
    }
}
