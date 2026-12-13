use anyhow::{Context, Result};
use certhoover::batch_records;
use certhoover::bloom::Bloom;
use certhoover::config::AppConfig;
use certhoover::reformat_cert_fields;
use certhoover::CertificateRow;
use clickhouse::Client;
use futures_util::{SinkExt, StreamExt};
use log::{info, warn};
use md5::{Digest, Md5};
use publicsuffix::List;
use std::collections::HashSet;
use std::time::Duration;
// systemd notification is only used if enabled in config
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use tokio_tungstenite::connect_async;

// hit-age telemetry counters - answers: what fraction of dedup hits would a
// 1-2 day in-memory window absorb? ts is only accurate for keys written
// after the 2026-12-11 ALTER (older rows carry the materialization stamp),
// so anything before TS_ACCURATE_SINCE classifies as legacy/unknown.
static LOOKUP_KEYS: AtomicU64 = AtomicU64::new(0);
static HIT_YOUNG: AtomicU64 = AtomicU64::new(0); // first seen < 24h ago
static HIT_MID: AtomicU64 = AtomicU64::new(0); // first seen 24h+ ago, post-ALTER
static HIT_LEGACY: AtomicU64 = AtomicU64::new(0); // pre-ALTER rows, true age unknown but old
const TS_ACCURATE_SINCE: u32 = 1768088700; // 2026-12-11 01:25:00 UTC - ALTER completion minus margin

// ---- in-memory dedup window ----
// Two generations of sharded hash sets, rotated every 12h: lookups consult
// both, inserts go to the current one - effective coverage 12-24h, matching
// the measured reality that ~100% of duplicate hits are younger than 24h.
// This is a pure CACHE: ClickHouse seen_certs stays the authoritative
// backstop, so eviction/rotation/cold-start cost IO but never correctness.
// Novel keys enter the cache only after their certs insert is durable, so
// memory can never drop a cert that was never written.
const MEMDEDUP_SHARDS: usize = 32;
const MEMDEDUP_CAP: u64 = 40_000_000; // stop caching beyond this - degrade to passthrough
static MEMHIT_KEYS: AtomicU64 = AtomicU64::new(0);

// ---- bloom filter front-end ----
// Superset-of-seen_certs probabilistic filter. A NEGATIVE test proves the
// key was never written - such keys skip the ClickHouse dedup lookup
// entirely, eliminating the random spindle reads that saturate the array.
// A positive test falls through to the authoritative lookup, so false
// positives cost one lookup and false drops cannot exist. Keys enter the
// filter inside record_seen (unconditionally, even if the ClickHouse write
// fails - extras only cost lookups, missing keys would break the proof)
// and during the initial backfill scan. See AGENTS.md for the full design.
static BLOOM: std::sync::OnceLock<Option<Bloom>> = std::sync::OnceLock::new();
static KEY_TEE_DIR: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();

fn key_tee_dir() -> Option<&'static str> {
    KEY_TEE_DIR.get().and_then(|o| o.as_deref())
}
static BLOOM_READ_ACTIVE: AtomicBool = AtomicBool::new(false);
// true once the in-memory bitset is a proven superset of seen_certs -
// either a complete snapshot merged or the scan finished. NOT the read
// gate: a crash-stale but complete bitset is still complete, and must
// be written as such - otherwise restarts trap in the staleness gate
// forever (the prod incident: writes blocked, gate re-armed every restart)
static BITSET_COMPLETE: AtomicBool = AtomicBool::new(false);
static BLOOM_POSITIVE: AtomicU64 = AtomicU64::new(0); // needed the CH lookup
static BLOOM_NEGATIVE: AtomicU64 = AtomicU64::new(0); // proven novel, no lookup

fn bloom() -> Option<&'static Bloom> {
    BLOOM.get().and_then(|o| o.as_ref())
}

fn bloom_read_active() -> bool {
    BLOOM_READ_ACTIVE.load(Ordering::Relaxed)
}

fn bitset_complete() -> bool {
    BITSET_COMPLETE.load(Ordering::Relaxed)
}

struct MemDedup {
    cur: Vec<std::sync::RwLock<HashSet<[u8; 16]>>>,
    prev: Vec<std::sync::RwLock<HashSet<[u8; 16]>>>,
    count: AtomicU64,
}

static MEMDEDUP: std::sync::OnceLock<MemDedup> = std::sync::OnceLock::new();

fn memdedup() -> &'static MemDedup {
    MEMDEDUP.get_or_init(|| MemDedup {
        cur: (0..MEMDEDUP_SHARDS)
            .map(|_| std::sync::RwLock::new(HashSet::new()))
            .collect(),
        prev: (0..MEMDEDUP_SHARDS)
            .map(|_| std::sync::RwLock::new(HashSet::new()))
            .collect(),
        count: AtomicU64::new(0),
    })
}

fn hex16(k: &str) -> Option<[u8; 16]> {
    if k.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    let b = k.as_bytes();
    for i in 0..16 {
        let hi = (b[i * 2] as char).to_digit(16)?;
        let lo = (b[i * 2 + 1] as char).to_digit(16)?;
        out[i] = (hi * 16 + lo) as u8;
    }
    Some(out)
}

fn memdedup_lookup(k: &str) -> bool {
    let Some(key) = hex16(k) else { return false };
    let md = memdedup();
    let shard = (key[0] as usize) % MEMDEDUP_SHARDS;
    if md.cur[shard]
        .read()
        .map(|s| s.contains(&key))
        .unwrap_or(false)
    {
        return true;
    }
    md.prev[shard]
        .read()
        .map(|s| s.contains(&key))
        .unwrap_or(false)
}

fn memdedup_insert(k: &str) {
    let Some(key) = hex16(k) else { return };
    let md = memdedup();
    if md.count.load(Ordering::Relaxed) >= MEMDEDUP_CAP {
        return; // over capacity: degrade to ClickHouse passthrough, never grow unbounded
    }
    let shard = (key[0] as usize) % MEMDEDUP_SHARDS;
    if let Ok(mut s) = md.cur[shard].write() {
        if s.insert(key) {
            md.count.fetch_add(1, Ordering::Relaxed);
        }
    }
}

// rotate: current becomes previous, previous is dropped, fresh current.
// Every 12h - entries thus live 12-24h, mirroring the hit-age measurement.
async fn memdedup_rotation_task() {
    let mut interval = tokio::time::interval(Duration::from_secs(12 * 3600));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        let md = memdedup();
        for i in 0..MEMDEDUP_SHARDS {
            if let (Ok(mut cur), Ok(mut prev)) = (md.cur[i].write(), md.prev[i].write()) {
                let evicted = std::mem::take(&mut *prev);
                *prev = std::mem::take(&mut *cur);
                drop(evicted);
            }
        }
        md.count.store(
            md.prev
                .iter()
                .filter_map(|s| s.read().ok())
                .map(|s| s.len() as u64)
                .sum(),
            Ordering::Relaxed,
        );
        info!(
            "memdedup: rotation complete, {} keys carried over",
            md.count.load(Ordering::Relaxed)
        );
    }
}
use tokio_tungstenite::tungstenite::Message;

#[tokio::main]
async fn main() -> Result<()> {
    // Allow config path override via CERTHOOVER_CONFIG env var
    let config_path =
        std::env::var("CERTHOOVER_CONFIG").unwrap_or_else(|_| "config.toml".to_string());
    let config = AppConfig::from_file(&config_path)
        .with_context(|| format!("Failed to load config from '{}':", config_path))?;

    // Set RUST_LOG from config if not already set
    if std::env::var("RUST_LOG").is_err() {
        std::env::set_var("RUST_LOG", &config.service.logging_level);
    }
    env_logger::init();

    // Larger buffer absorbs bursts: if the batcher falls behind, the ws task
    // stalls here instead of backpressuring TCP until certstream-server drops.
    // ws buffer absorbs insert-side variance: 32k messages is ~30-60s of
    // typical traffic, orders of magnitude beyond certstream-server's own
    // per-client buffer - the server drops certs when IT fills, so every
    // message of slack here is loss avoidance.
    let (ws_sender, ws_receiver) = tokio::sync::mpsc::channel(32768);
    let (batch_sender, batch_receiver) = tokio::sync::mpsc::channel(12);

    let batch_size = config.service.batch_size;
    let max_batch_age = Duration::from_secs(config.service.max_batch_age_secs);

    let certstream_url = config.certstream.url.clone();
    let clickhouse_cfg = config.clickhouse;
    let mut ch_client = Client::default()
        .with_url(format!(
            "http://{}:{}",
            clickhouse_cfg.host, clickhouse_cfg.port
        ))
        .with_database(clickhouse_cfg.database);
    if !clickhouse_cfg.user.is_empty() {
        ch_client = ch_client.with_user(clickhouse_cfg.user);
    }
    if !clickhouse_cfg.password.is_empty() {
        ch_client = ch_client.with_password(clickhouse_cfg.password);
    }

    let ws_sender_clone = ws_sender.clone();
    // hit-age telemetry reporter: emits per-minute dedup composition so the
    // memory-window sizing question gets answered with real stream data.
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            let keys = LOOKUP_KEYS.swap(0, Ordering::Relaxed);
            let young = HIT_YOUNG.swap(0, Ordering::Relaxed);
            let mid = HIT_MID.swap(0, Ordering::Relaxed);
            let legacy = HIT_LEGACY.swap(0, Ordering::Relaxed);
            let memhits = MEMHIT_KEYS.swap(0, Ordering::Relaxed);
            let bloompos = BLOOM_POSITIVE.swap(0, Ordering::Relaxed);
            let bloomneg = BLOOM_NEGATIVE.swap(0, Ordering::Relaxed);
            let hits = young + mid + legacy;
            if keys > 0 || bloomneg > 0 {
                // warn-level on purpose: production runs logging_level=warn, and
                // this telemetry is the measurement output, not noise.
                warn!(
                    "dedup-telemetry: keys={keys} memhits={memhits} chhits={hits} young<24h={young} mid24h+={mid} legacy={legacy} bloompos={bloompos} bloomneg={bloomneg}",
                );
            }
        }
    });

    tokio::spawn(memdedup_rotation_task());

    if let Some(bcfg) = config.bloom.as_ref().filter(|b| !b.disabled) {
        bloom_startup(bcfg, ch_client.clone()).await;
    }

    let websocket_task = tokio::spawn(async move {
        read_websocket(&certstream_url, ws_sender_clone).await;
    });

    let batcher_task = tokio::spawn(async move {
        batch_records(ws_receiver, batch_sender, batch_size, max_batch_age).await;
    });

    let enable_systemd_notify = config.service.enable_systemd_notify.unwrap_or(false);
    let debug_log_first_batch_record = config.service.debug_log_first_batch_record;

    if let Some(dir) = &config.service.key_tee_dir {
        match std::fs::create_dir_all(dir) {
            Ok(()) => {
                info!("key tee active: appending seen keys to {dir}/keys-*.hex");
                let _ = KEY_TEE_DIR.set(Some(dir.clone()));
            }
            Err(e) => warn!("key_tee_dir {dir} not creatable, tee disabled: {e}"),
        }
    } else {
        let _ = KEY_TEE_DIR.set(None);
    }

    // Parallel insert workers: each batch costs three serialized ClickHouse
    // round trips (dedup lookup, insert, record_seen) - a single consumer
    // caps below the ingestion rate whenever a round trip degrades, which
    // backpressures the websocket until certstream-server starts dropping
    // certs. N workers overlap the round trips; insert order does not
    // matter. Duplicates from racing dedup checks are rare and explicitly
    // tolerated over loss by the pipeline design.
    let workers = config.service.insert_workers.max(1);
    maybe_create_table(&ch_client).await?;
    let shared_receiver = std::sync::Arc::new(tokio::sync::Mutex::new(batch_receiver));
    let mut worker_handles = Vec::new();
    for id in 0..workers {
        let client = ch_client.clone();
        let rx = shared_receiver.clone();
        worker_handles.push(tokio::spawn(async move {
            insert_records(
                client,
                rx,
                enable_systemd_notify,
                debug_log_first_batch_record,
                id,
            )
            .await
        }));
    }
    info!("started {workers} insert workers");

    websocket_task.await.context("Websocket task failed")?;
    batcher_task.await.context("Batcher task failed")?;
    for h in worker_handles {
        h.await.context("Insert worker panicked")??;
    }
    Ok(())
}

// ---- bloom startup / persistence / backfill ----

const BLOOM_PROGRESS_FILE: &str = "/var/lib/certhoover/bloom.progress";
/// snapshot younger than this at startup means a clean SIGTERM shutdown -
/// the filter is gapless and the read side may activate immediately.
const CLEAN_SHUTDOWN_SECS: u64 = 30 * 60;
/// after a crash (stale snapshot), gap keys need this long to age out of
/// the measured ~100%-young-hit window before reads may activate.
const STALE_GATE_SECS: u64 = 24 * 3600;
const BACKFILL_PAGE: usize = 5_000_000;
const BACKFILL_PAGE_SLEEP_MS: u64 = 250;

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn write_snapshot_file(path: &str, b: &Bloom, complete: bool) {
    // never overwrite a complete snapshot with an incomplete one: partial
    // bitsets carry zero read-side value, and clobbering good state forces
    // a pointless full rescan (this exact regression happened in prod).
    if !complete {
        if let Ok(mut f) = std::fs::File::open(path) {
            let mut head = [0u8; 64];
            use std::io::Read;
            let n = f.read(&mut head).unwrap_or(0);
            if Bloom::probe_snapshot_complete(&head[..n], b.nbits()) == Some(true) {
                warn!("bloom: keeping existing COMPLETE snapshot - not overwriting with partial state");
                return;
            }
        }
    }
    let tmp = format!("{path}.tmp");
    let written = std::fs::File::create(&tmp)
        .map(std::io::BufWriter::new)
        .and_then(|w| b.write_snapshot_streaming(w, unix_now(), complete));
    if let Err(e) = written {
        warn!("bloom snapshot write failed: {e}");
        return;
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        warn!("bloom snapshot rename failed: {e}");
    }
}

/// Stream a snapshot file chunk by chunk, OR-merging words directly into
/// the live bitset. Peak memory stays flat regardless of filter size.
/// Returns (inserted, unix_ts, complete) or None if invalid/mismatched.
fn stream_merge_snapshot(path: &str, capacity_keys: u64) -> Option<(u64, u64, bool)> {
    use certhoover::bloom::{BITS_PER_KEY, FLAG_COMPLETE, SNAPSHOT_HEADER, SNAPSHOT_MAGIC};
    use std::io::Read;
    let b = bloom()?;
    let mut f = std::fs::File::open(path).ok()?;
    let mut header = vec![0u8; SNAPSHOT_HEADER];
    f.read_exact(&mut header).ok()?;
    if &header[0..8] != SNAPSHOT_MAGIC {
        return None;
    }
    let nbits = u64::from_le_bytes(header[8..16].try_into().ok()?);
    let inserted = u64::from_le_bytes(header[16..24].try_into().ok()?);
    let ts = u64::from_le_bytes(header[24..32].try_into().ok()?);
    let flags = u64::from_le_bytes(header[32..40].try_into().ok()?);
    if nbits != capacity_keys * BITS_PER_KEY {
        return None;
    }
    if b.nbits() != nbits {
        return None;
    }
    // chunked merge: 1M u64 words (8MB) per iteration
    let total_words = nbits.div_ceil(64) as usize;
    let mut word_idx = 0usize;
    let mut buf = vec![0u8; 8 * 1024 * 1024];
    while word_idx < total_words {
        let want = std::cmp::min(buf.len(), (total_words - word_idx) * 8);
        if f.read_exact(&mut buf[..want]).is_err() {
            return None;
        }
        let (words8, _) = buf[..want].as_chunks::<8>();
        for chunk in words8 {
            let w = u64::from_le_bytes(*chunk);
            if w != 0 {
                b.or_word(word_idx, w);
            }
            word_idx += 1;
        }
    }
    Some((inserted, ts, flags & FLAG_COMPLETE != 0))
}

async fn bloom_startup(bcfg: &certhoover::config::BloomConfig, client: Client) {
    let capacity = bcfg.capacity_keys;
    let file = bcfg.file.clone();

    // allocation must finish before BLOOM.set: workers start right after
    // this function returns, and every record_seen key MUST land in the
    // filter. zeroing ~11.5GB is a memory-bandwidth operation (~2s), so the
    // pipeline startup cost is small. the slow part - reading the snapshot
    // off disk - happens in the background below.
    let bloom_instance = match Bloom::new(capacity) {
        Some(b) => b,
        None => {
            warn!("bloom: allocation failed ({capacity} keys) - running without bloom, dedup unchanged");
            let _ = BLOOM.set(None);
            return;
        }
    };
    if BLOOM.set(Some(bloom_instance)).is_err() {
        warn!("bloom: already initialized - bug");
        return;
    }

    // SIGTERM: final snapshot so deploy restarts reload a gapless filter.
    // written to tmp + renamed, so a kill mid-write keeps the previous one.
    {
        let file = file.clone();
        tokio::spawn(async move {
            if let Ok(mut sig) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            {
                sig.recv().await;
                if let Some(b) = bloom() {
                    warn!("bloom: SIGTERM - writing final snapshot");
                    write_snapshot_file(&file, b, bitset_complete());
                    warn!("bloom: final snapshot written, exiting");
                }
                std::process::exit(0);
            }
        });
    }

    // periodic snapshots: crash protection. hourly sequential write.
    {
        let file = file.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(3600));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                if let Some(b) = bloom() {
                    let complete = bitset_complete();
                    let f = file.clone();
                    tokio::task::spawn_blocking(move || write_snapshot_file(&f, b, complete))
                        .await
                        .ok();
                }
            }
        });
    }

    // background: snapshot load + activation decision + backfill launch.
    // the load merges with OR semantics, so live hook inserts during it are
    // never lost. ingestion does not wait for any of this.
    tokio::spawn(async move {
        // streaming merge: reading the whole snapshot into memory first
        // would transiently triple the footprint (bitset + file bytes +
        // parsed words) and thrash the host. chunk-wise OR-merge peaks at
        // the bitset plus a few MB of buffer.
        let loaded = {
            let file2 = file.clone();
            tokio::task::spawn_blocking(move || stream_merge_snapshot(&file2, capacity))
                .await
                .ok()
                .flatten()
        };

        let mut need_backfill = true;
        let mut resume_from: Option<String> = None;
        if let Some((inserted, ts, complete)) = loaded {
            if complete {
                BITSET_COMPLETE.store(true, Ordering::Relaxed);
            }
            let age = unix_now().saturating_sub(ts);
            warn!("bloom: snapshot merged, {inserted} keys, complete={complete}, age={age}s");
            match (complete, age <= CLEAN_SHUTDOWN_SECS) {
                (true, true) => {
                    BLOOM_READ_ACTIVE.store(true, Ordering::Relaxed);
                    need_backfill = false;
                    warn!("bloom: clean shutdown snapshot - read side ACTIVE immediately");
                }
                (true, false) => {
                    // crash with a complete filter: no rescan needed, but gap
                    // keys force the staleness gate before reads activate.
                    need_backfill = false;
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_secs(STALE_GATE_SECS)).await;
                        BLOOM_READ_ACTIVE.store(true, Ordering::Relaxed);
                        warn!("bloom: staleness gate expired - read side ACTIVE");
                    });
                }
                (false, true) => {
                    // clean shutdown mid-backfill: hooks covered all writes
                    // up to the final snapshot and nothing was written while
                    // down, so resuming the scan at the progress position is
                    // exact.
                    resume_from = std::fs::read_to_string(BLOOM_PROGRESS_FILE)
                        .ok()
                        .map(|s| s.trim().to_string())
                        .filter(|s| s.len() == 32);
                }
                (false, false) => {
                    // crash mid-backfill: keys written in the crash gap sort
                    // anywhere in the keyspace, so a sorted resume would skip
                    // those before the position. correctness demands a full
                    // rescan from zero (loaded bits stay valid, scan is
                    // idempotent - cost is only scan time).
                }
            }
        }

        // backfill runs inside this process so live hook inserts and the
        // scan share one bitset - union of (table contents up to scan
        // position) and (all keys written meanwhile) is exactly the
        // invariant the read side needs at completion.
        if need_backfill {
            tokio::spawn(bloom_backfill(client, file, resume_from));
        }
    });
}

async fn bloom_backfill(client: Client, file: String, resume_from: Option<String>) {
    warn!("bloom: backfill starting (resume_from={resume_from:?}) - throttled paginated scan");
    let mut last = resume_from.unwrap_or_else(|| "00000000000000000000000000000000".to_string());
    loop {
        let q = format!(
            "SELECT lower(hex(h)) FROM seen_certs WHERE h > unhex('{last}') ORDER BY h LIMIT {BACKFILL_PAGE}"
        );
        let page: Vec<String> = match client.query(&q).fetch_all::<String>().await {
            Ok(p) => p,
            Err(e) => {
                warn!("bloom backfill page failed, retrying in 60s: {e}");
                tokio::time::sleep(Duration::from_secs(60)).await;
                continue;
            }
        };
        let n = page.len();
        if let Some(b) = bloom() {
            // parallel insert: single-threaded random access over 11.5GB is
            // memory-latency bound (and fault-paced while pages recover from
            // swap) - spreading across cores pipelines the latency. chunks
            // keep their key order, only insertion order across the bitset
            // changes, which is irrelevant for a filter.
            const INSERT_THREADS: usize = 8;
            let mut handles = Vec::new();
            for chunk in page.chunks(page.len().div_ceil(INSERT_THREADS).max(1)) {
                let chunk: Vec<String> = chunk.to_vec();
                handles.push(tokio::task::spawn_blocking(move || {
                    for hexk in &chunk {
                        if let Some(key) = hex16(hexk) {
                            b.insert(&key);
                        }
                    }
                }));
            }
            for h in handles {
                h.await.ok();
            }
        }
        if let Some(maxk) = page.last() {
            last = maxk.clone();
            std::fs::write(BLOOM_PROGRESS_FILE, &last).ok();
        }
        if n < BACKFILL_PAGE {
            break; // final partial page - scan complete
        }
        tokio::time::sleep(Duration::from_millis(BACKFILL_PAGE_SLEEP_MS)).await;
    }
    // scan finished: hooks covered concurrent writes, filter is now a proven
    // superset of seen_certs. activate reads and persist the complete state.
    BITSET_COMPLETE.store(true, Ordering::Relaxed);
    BLOOM_READ_ACTIVE.store(true, Ordering::Relaxed);
    if let Some(b) = bloom() {
        let inserted = b.inserted();
        let fp = b.fp_rate();
        write_snapshot_file(&file, b, true);
        std::fs::remove_file(BLOOM_PROGRESS_FILE).ok();
        warn!("bloom: BACKFILL COMPLETE - {inserted} keys, fp_rate={fp:.4} - read side ACTIVE");
    }
}

async fn maybe_create_table(client: &Client) -> anyhow::Result<()> {
    let create_table_query = r#"
CREATE TABLE IF NOT EXISTS certs
(
    `timestamp` DateTime DEFAULT now() CODEC(DoubleDelta, LZ4),
    `cert_index` UInt64 CODEC(T64, ZSTD(1)),
    `cert_link` String CODEC(ZSTD(3)),
    `domain` String CODEC(ZSTD(3)),
    `hostnames` String CODEC(ZSTD(3)),
    `tld` LowCardinality(String),
    `root_domain` LowCardinality(String),
    `fingerprint` String,
    `not_after` UInt64 CODEC(T64, ZSTD(1)),
    `not_before` UInt64 CODEC(T64, ZSTD(1)),
    `serial_number` String,
    `c` LowCardinality(String),
    `cn` String CODEC(ZSTD(3)),
    `l` LowCardinality(String),
    `o` LowCardinality(String),
    `ou` LowCardinality(String),
    `st` LowCardinality(String),
    `aggregated` String CODEC(ZSTD(3)),
    `email_address` String CODEC(ZSTD(3)),
    `authority_info_access` String CODEC(ZSTD(3)),
    `authority_key_identifier` String CODEC(ZSTD(3)),
    `basic_constraints` LowCardinality(String),
    `certificate_policies` String CODEC(ZSTD(3)),
    `ctl_signed_certificate_timestamp` String CODEC(ZSTD(3)),
    `extended_key_usage` LowCardinality(String),
    `key_usage` LowCardinality(String),
    `subject_alt_name` String CODEC(ZSTD(3)),
    `subject_key_identifier` String CODEC(ZSTD(3)),
    `signature_algorithm` LowCardinality(String),
    `domain_rev` String MATERIALIZED reverse(domain)
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(timestamp)
ORDER BY (domain, not_before, cert_index)
SETTINGS index_granularity = 8192"#;

    client.query(create_table_query).execute().await?;
    Ok(())
}

async fn insert_rows(client: &Client, rows: &[CertificateRow]) -> Result<()> {
    let mut inserter = client.insert::<CertificateRow>("certs").await?;
    for row in rows {
        inserter.write(row).await?;
    }
    inserter.end().await?;
    Ok(())
}

// dedup_key collapses precert/leaf pairs and multi-log copies of the same
// cert: serial_number is unique per issuing key (authority_key_identifier),
// and issuer guards CAs that log entries without AKI data. md5 is used
// because ClickHouse, Rust and Go all produce identical digests - the
// seen_certs seed was built with MD5(concat(serial,'|',aki,'|',issuer)).
fn dedup_key(row: &CertificateRow) -> String {
    format!(
        "{:x}",
        Md5::digest(format!(
            "{}|{}|{}",
            row.serial_number, row.authority_key_identifier, row.issuer
        ))
    )
}

// Chunk size for the h IN (...) lookup - each unhex('<64 hex>') literal is
// ~74 bytes, so 3000 keys (~220KiB) stays under ClickHouse's default
// max_query_size (256KiB).
const DEDUP_CHUNK: usize = 3000;

// filter_seen drops rows whose dedup key is already in certstream.seen_certs.
// Returns the rows to insert plus their keys; on query failure it warns and
// passes everything through (a rare dupe beats a dropped cert).

async fn filter_seen(
    client: &Client,
    rows: Vec<(CertificateRow, String)>,
) -> Vec<(CertificateRow, String)> {
    if rows.is_empty() {
        return rows;
    }
    // memory window first: a hit here is a certain duplicate (the key only
    // enters the cache after its certs insert was durable) and saves the
    // ClickHouse round trip plus - more importantly - the random spindle
    // seeks the array is saturated with.
    let before = rows.len();
    let rows: Vec<(CertificateRow, String)> = rows
        .into_iter()
        .filter(|(_, k)| !memdedup_lookup(k))
        .collect();
    let memhits = before - rows.len();
    if memhits > 0 {
        MEMHIT_KEYS.fetch_add(memhits as u64, Ordering::Relaxed);
    }
    if rows.is_empty() {
        return rows;
    }
    // bloom gate: negatives are PROVEN novel - they pass straight to the
    // insert path with no ClickHouse lookup. positives keep the exact old
    // behavior (authoritative lookup confirms or drops them).
    let mut proven_novel: Vec<(CertificateRow, String)> = Vec::new();
    let rows: Vec<(CertificateRow, String)> = if bloom_read_active() {
        let b = bloom().expect("read-active implies allocated");
        let mut lookup_rows = Vec::new();
        for row in rows.into_iter() {
            match hex16(&row.1) {
                Some(key) if !b.test(&key) => {
                    BLOOM_NEGATIVE.fetch_add(1, Ordering::Relaxed);
                    proven_novel.push(row);
                }
                _ => {
                    BLOOM_POSITIVE.fetch_add(1, Ordering::Relaxed);
                    lookup_rows.push(row);
                }
            }
        }
        lookup_rows
    } else {
        rows
    };
    if rows.is_empty() {
        return proven_novel;
    }
    let mut known: HashSet<String> = HashSet::new();
    let keys: Vec<&str> = rows.iter().map(|(_, k)| k.as_str()).collect();
    for chunk in keys.chunks(DEDUP_CHUNK) {
        let list = chunk
            .iter()
            .map(|k| format!("unhex('{k}')"))
            .collect::<Vec<_>>()
            .join(",");
        let res = client
            .query(&format!(
                "SELECT lower(hex(h)), toUnixTimestamp(ts) FROM seen_certs WHERE h IN ({list})"
            ))
            .fetch_all::<(String, u32)>()
            .await;
        match res {
            Ok(found) => {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as u32)
                    .unwrap_or(0);
                LOOKUP_KEYS.fetch_add(chunk.len() as u64, Ordering::Relaxed);
                for (_h, ts) in &found {
                    if *ts < TS_ACCURATE_SINCE {
                        HIT_LEGACY.fetch_add(1, Ordering::Relaxed);
                    } else if now.saturating_sub(*ts) < 24 * 3600 {
                        HIT_YOUNG.fetch_add(1, Ordering::Relaxed);
                    } else {
                        HIT_MID.fetch_add(1, Ordering::Relaxed);
                    }
                }
                known.extend(found.into_iter().map(|(h, _)| h));
            }
            Err(e) => {
                warn!("seen_certs lookup failed, inserting unfiltered: {e}");
                return rows;
            }
        }
    }
    let mut out = rows
        .into_iter()
        .filter(|(_, k)| !known.contains(k))
        .collect::<Vec<_>>();
    out.extend(proven_novel);
    out
}

// UTC yyyymmdd-hh for tee rotation, without a date dependency: civil
// calendar from unix epoch days (Hinnant's algorithm)
fn hour_stamp() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let days = secs.div_euclid(86400);
    let hour = secs.rem_euclid(86400) / 3600;
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}{m:02}{d:02}-{hour:02}")
}

async fn record_seen(client: &Client, keys: &[String]) {
    // bloom first, unconditionally: every key aimed at seen_certs must be in
    // the filter before it can land in the table. Keys whose insert later
    // fails become harmless filter-only entries (they cost one lookup).
    if let Some(b) = bloom() {
        for k in keys {
            if let Some(key) = hex16(k) {
                b.insert(&key);
            }
        }
    }
    if let Some(dir) = key_tee_dir() {
        // hourly rotation keeps files pull-and-delete friendly: a consumer
        // rsyncs closed hours and removes them, never touching the live one
        let stamp = hour_stamp();
        let path = format!("{}/keys-{stamp}.hex", dir.trim_end_matches('/'));
        let mut body = String::with_capacity(keys.len() * 33);
        for k in keys {
            body.push_str(k);
            body.push('\n');
        }
        use tokio::io::AsyncWriteExt;
        match tokio::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .await
        {
            Ok(mut f) => {
                if let Err(e) = f.write_all(body.as_bytes()).await {
                    warn!("key tee write failed: {e}");
                }
            }
            Err(e) => warn!("key tee open failed: {e}"),
        }
    }
    for chunk in keys.chunks(DEDUP_CHUNK) {
        let list = chunk
            .iter()
            .map(|k| format!("unhex('{k}')"))
            .collect::<Vec<_>>()
            .join(",");
        let q = format!("INSERT INTO seen_certs (h) SELECT arrayJoin([{list}])");
        if let Err(e) = client.query(&q).execute().await {
            warn!("seen_certs insert failed: {e}");
        }
    }
}

async fn insert_records(
    client: Client,
    batch_receiver: std::sync::Arc<
        tokio::sync::Mutex<tokio::sync::mpsc::Receiver<Vec<TransparencyRecord>>>,
    >,
    enable_systemd_notify: bool,
    debug_log_first_batch_record: bool,
    worker_id: usize,
) -> Result<()> {
    // Process batch of records for insertion.
    // List::default() is an EMPTY list (wildcard rule only) - suffix()
    // would return the last label and domain() the last two labels,
    // breaking tld/root_domain for every multi-label public suffix
    // (github.io, pages.dev, co.uk, s3-*.amazonaws.com...). A current
    // snapshot of publicsuffix.org's list is vendored into the binary.
    let list = List::from_bytes(include_bytes!("../public_suffix_list.dat"))
        .expect("embedded public_suffix_list.dat must parse");

    // Ping the watchdog on an independent cadence - a slow ClickHouse call
    // (big dedup lookup, contended insert) must not starve liveness pings.
    if enable_systemd_notify && worker_id == 0 {
        #[cfg(unix)]
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(25));
            loop {
                tick.tick().await;
                let _ = systemd::daemon::notify(false, std::iter::once(&("WATCHDOG", "1")));
            }
        });
    }

    // NB: the lock must drop before processing starts - a while-let
    // scrutinee temporary lives for the whole body, which would serialize
    // every worker onto one mutex. recv inside a block, process outside.
    loop {
        let batch = {
            let mut rx = batch_receiver.lock().await;
            rx.recv().await
        };
        let Some(batch) = batch else { break };
        if debug_log_first_batch_record {
            if let Some(first) = batch.first() {
                info!("First record in batch: {:?}", first);
            } else {
                info!("Batch is empty, no first record to log.");
            }
        }

        // Local dedup first: the same cert lands in several logs within
        // seconds, so copies frequently share one batch. The HashSet keeps
        // the first (row, key) per dedup key.
        let mut local: HashSet<String> = HashSet::new();
        let mut rows: Vec<(CertificateRow, String)> = Vec::with_capacity(batch.len());
        for record in &batch {
            match &record.data {
                Some(data) => {
                    let row = reformat_cert_fields(data, &list);
                    let key = dedup_key(&row);
                    if local.insert(key.clone()) {
                        rows.push((row, key));
                    }
                }
                None => warn!("Record missing data field: {:?}", record),
            }
        }

        // Then drop certs already stored (seen in earlier batches/logs) -
        // survivors get their keys recorded so later copies are skipped.
        let rows = filter_seen(&client, rows).await;
        let keys: Vec<String> = rows.iter().map(|(_, k)| k.clone()).collect();
        let rows: Vec<CertificateRow> = rows.into_iter().map(|(r, _)| r).collect();

        // A batch consisting only of data-less records has nothing to insert.
        if rows.is_empty() {
            continue;
        }

        const MAX_ATTEMPTS: u32 = 5;
        let mut attempt: u32 = 0;
        loop {
            match insert_rows(&client, &rows).await {
                Ok(()) => break,
                Err(e) => {
                    attempt += 1;
                    if attempt >= MAX_ATTEMPTS {
                        anyhow::bail!("Failed to insert block after {MAX_ATTEMPTS} attempts: {e}");
                    }
                    warn!("Insert attempt {attempt}/{MAX_ATTEMPTS} failed: {e}; retrying");
                    tokio::time::sleep(Duration::from_secs(attempt as u64)).await;
                }
            }
        }
        // record_seen in a detached task: the insert is durable at this
        // point, so a late seen-record only widens the dupe window slightly
        // instead of failing certs - and the worker starts the next batch's
        // round trips immediately instead of serializing a third RTT.
        {
            let client = client.clone();
            tokio::spawn(async move {
                keys.iter().for_each(|k| memdedup_insert(k));
                record_seen(&client, &keys).await;
            });
        }
        info!(
            "Written batch of {} records, expanded to {} rows ({} already seen)",
            batch.len(),
            rows.len(),
            local.len() - rows.len()
        );
    }
    Ok(())
}

async fn read_websocket(url: &str, ws_write_channel: tokio::sync::mpsc::Sender<String>) {
    loop {
        let ws_stream = match connect_async(url).await {
            Ok((stream, _)) => stream,
            Err(e) => {
                warn!("Error connecting to websocket: {:?}", e);
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
        };

        let (mut write, mut read) = ws_stream.split();
        let mut error_count: u16 = 0;
        let max_errors = 5;
        let mut ping_ticker = tokio::time::interval(Duration::from_secs(5));
        ping_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                _ = ping_ticker.tick() => {
                    info!("Sending ping");
                    if let Err(e) = write.send(Message::Ping(vec![])).await {
                        warn!("Error sending ping: {:?}", e);
                    }
                }
                msg = read.next() => {
                    match msg {
                        Some(Ok(msg)) => match msg {
                            Message::Text(text) => {
                                if ws_write_channel.send(text).await.is_err() {
                                    warn!("Websocket channel closed");
                                    break;
                                }
                            }
                            Message::Close(_) => {
                                info!("Connection closed");
                                break;
                            }
                            Message::Ping(_) => {
                                info!("Received ping");
                                if let Err(e) = write.send(Message::Pong(vec![])).await {
                                    warn!("Error sending pong: {:?}", e);
                                }
                            }
                            Message::Pong(_) => {
                                info!("Received pong");
                            }
                            _ => {
                                info!("Ignoring message: {:?}", msg);
                            }
                        },
                        Some(Err(e)) => {
                            error_count += 1;
                            warn!(
                                "[{}/{}] Error reading message: {:?}",
                                error_count, max_errors, e
                            );
                            if error_count >= max_errors {
                                warn!("Too many errors, closing connection");
                                break;
                            }
                        }
                        None => {
                            warn!("Websocket stream ended");
                            break;
                        }
                    }
                }
            }
        }
    }
}

// Types and batch_records moved to lib.rs
use certhoover::TransparencyRecord;
