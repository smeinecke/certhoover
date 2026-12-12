
## Dedup bloom front-end - approved design (2026-12-11)

Context: array is pinned at random-read ceiling; dedup lookups cost ~700KB/key
(~2.3GB per 3000-key batch, verified in system.processes). Memory window
(24h, generation-rotating, in src/main.rs) absorbs positive hits; bloom
front-end is the approved next step to eliminate negative-confirmation reads.

Design (user approved tight variant: ~2% FP):
- bloom negative = PROOF of novelty (no false negatives) -> insert without
  disk lookup, zero correctness loss. false positives cost only a lookup.
- CORRECTNESS INVARIANT: bloom must be a superset of seen_certs at all times.
  Keys are inserted into the filter when written; never removed (TTL expiry
  causes only harmless FP drift).
- corpus today: 10.6B keys -> 8 bits/key at k=6 hashes ~ 11GB bitset.
  Corpus converges to ~4.7B over ~6 months as the 190d TTL expires the
  pre-ALTER cohort. Consider building with key-count-estimated exact sizing
  (modulo indexing, not pow2) to avoid wasting 2-6GB on pow2 rounding.
- hashing: keys are already uniform md5 - use first 8 bytes as h1, next 8 as
  h2, positions = h1 + i*h2 (Kirsch-Mitzenmacher), k=6, no rehashing needed.
- rollout: (1) insertion-side hooks first (zero behavioral risk), (2) one-time
  backfill scan of seen_certs - throttled/overnight, costs 30-60min array IO,
  (3) activate lookup short-circuit only after backfill completes, gated by a
  persistent ready-marker file.
- verify memory headroom on the 31GB host before activation; ClickHouse page
  cache needs drop as dedup reads vanish, partially compensating.

## Sizing reality check (2026-12-12, hard-won)

The approved 11.5GB tight variant (11.5B keys x 8 bits) is PHYSICALLY
incompatible with the 31GB host: OOM-killed roughly hourly (10:28, 09:21,
08:17, 06:13...), each SIGKILL losing the final snapshot and forcing a
crash-path full rescan - sisyphean. Deployed compromise:

- capacity 6B keys x 8 bits = 6GB bitset. Interim FP ~15% at the current
  10.6B-key corpus (still eliminates ~84% of novel-key lookups), converging
  to <1% as the 190d TTL shrinks the table toward ~4.7B keys.
- batch channel 64 -> 12 slots: the old depth x 50k fat rows was a multi-GB
  backpressure memory bomb feeding the OOM.
- positions depend on nbits: any capacity change invalidates snapshots and
  requires rescanning from zero (parse rejects mismatched nbits safely).

Lesson: on this box, memory economics dominate every bloom design choice.
Measure host memory pressure before changing capacity upward again.
