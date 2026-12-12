use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub struct CertstreamConfig {
    pub url: String,
}

#[derive(Debug, Deserialize)]
pub struct ClickhouseConfig {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: String,
    pub database: String,
}

#[derive(Debug, Deserialize)]
pub struct ServiceConfig {
    #[serde(default)]
    pub enable_systemd_notify: Option<bool>,
    pub batch_size: usize,
    pub max_batch_age_secs: u64,
    pub logging_level: String,
    // parallel insert workers consuming the batch channel - one worker
    // serializes three ClickHouse round trips (dedup lookup, insert,
    // record_seen) per batch and throughput-caps at the ingestion rate
    #[serde(default = "default_insert_workers")]
    pub insert_workers: usize,
    #[serde(default)]
    pub debug_log_first_batch_record: bool,
    // when set, every key written to seen_certs is also appended to hourly
    // rotating files in this directory - an append-only feed consumers like
    // the ctwork02 prefilter replica pull to stay fresh
    #[serde(default)]
    pub key_tee_dir: Option<String>,
}

fn default_insert_workers() -> usize {
    4
}


#[derive(Debug, Deserialize)]
pub struct BloomConfig {
    /// bitset capacity in keys - sized for the converging corpus; exact
    /// modulo sizing, positions depend on it so resizing means rebuild
    #[serde(default = "default_bloom_capacity")]
    pub capacity_keys: u64,
    /// snapshot file path (root fs - NOT the contended array if avoidable)
    #[serde(default = "default_bloom_file")]
    pub file: String,
    /// master switch - when false the process never allocates the bitset
    #[serde(default)]
    pub disabled: bool,
}

fn default_bloom_capacity() -> u64 {
    11_500_000_000
}

fn default_bloom_file() -> String {
    "/var/lib/certhoover/bloom.snap".to_string()
}

#[derive(Debug, Deserialize)]
pub struct AppConfig {
    pub certstream: CertstreamConfig,
    pub clickhouse: ClickhouseConfig,
    pub service: ServiceConfig,
    #[serde(default)]
    pub bloom: Option<BloomConfig>,
}

impl AppConfig {
    pub fn from_file<P: AsRef<std::path::Path>>(path: P) -> Result<Self, config::ConfigError> {
        let builder = config::Config::builder().add_source(config::File::from(path.as_ref()));
        builder.build()?.try_deserialize()
    }
}
