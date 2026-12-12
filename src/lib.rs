pub mod bloom;
pub mod config;
pub use crate::config::ServiceConfig;
use publicsuffix::Psl;
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Debug, Clone, Serialize, clickhouse::Row)]
pub struct CertificateRow {
    pub cert_index: u64,
    pub cert_link: String,
    pub fingerprint: String,
    pub not_after: u64,
    pub not_before: u64,
    pub serial_number: String,
    pub c: String,
    pub cn: String,
    pub l: String,
    pub o: String,
    pub ou: String,
    pub st: String,
    pub aggregated: String,
    pub email_address: String,
    pub domain: String,
    pub hostnames: String,
    pub tld: String,
    pub root_domain: String,
    pub authority_info_access: String,
    pub authority_key_identifier: String,
    pub basic_constraints: String,
    pub certificate_policies: String,
    pub ctl_signed_certificate_timestamp: String,
    pub extended_key_usage: String,
    pub key_usage: String,
    pub subject_alt_name: String,
    pub subject_key_identifier: String,
    pub signature_algorithm: String,
    pub issuer: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransparencyRecordData {
    pub cert_index: u64,
    pub cert_link: String,
    pub leaf_cert: LeafCert,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransparencyRecord {
    pub data: Option<TransparencyRecordData>,
    pub message_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeafCert {
    pub all_domains: Vec<String>,
    pub fingerprint: String,
    pub not_after: u64,
    pub not_before: u64,
    pub serial_number: String,
    pub subject: Subject,
    #[serde(default)]
    pub issuer: Option<Subject>,
    pub extensions: Extensions,
    pub signature_algorithm: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Subject {
    pub c: Option<String>,
    pub cn: Option<String>,
    pub l: Option<String>,
    pub o: Option<String>,
    pub ou: Option<String>,
    pub st: Option<String>,
    pub aggregated: Option<String>,
    #[serde(alias = "emailAddress")]
    pub email_address: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Extensions {
    #[serde(alias = "authorityInfoAccess")]
    pub authority_info_access: Option<String>,
    #[serde(alias = "authorityKeyIdentifier")]
    pub authority_key_identifier: Option<String>,
    #[serde(alias = "basicConstraints")]
    pub basic_constraints: Option<String>,
    #[serde(alias = "certificatePolicies")]
    pub certificate_policies: Option<String>,
    #[serde(alias = "ctlSignedCertificateTimestamp")]
    pub ctl_signed_certificate_timestamp: Option<String>,
    #[serde(alias = "extendedKeyUsage")]
    pub extended_key_usage: Option<String>,
    #[serde(alias = "keyUsage")]
    pub key_usage: Option<String>,
    #[serde(alias = "subjectAltName")]
    pub subject_alt_name: Option<String>,
    #[serde(alias = "subjectKeyIdentifier")]
    pub subject_key_identifier: Option<String>,
}

pub fn parse_subject_aggregated(aggregated: &str) -> std::collections::HashMap<&str, &str> {
    let mut map = std::collections::HashMap::new();
    for part in aggregated.split('/') {
        if let Some((key, value)) = part.split_once('=') {
            map.insert(key, value);
        }
    }
    map
}

fn is_ip(s: &str) -> bool {
    s.parse::<std::net::IpAddr>().is_ok()
}

pub fn reformat_cert_fields(
    data: &TransparencyRecordData,
    list: &publicsuffix::List,
) -> CertificateRow {
    let agg_map = data
        .leaf_cert
        .subject
        .aggregated
        .as_ref()
        .map(|agg| parse_subject_aggregated(agg));

    let get_field = |key: &str, orig: &Option<String>| -> String {
        orig.as_deref()
            .or_else(|| agg_map.as_ref().and_then(|m| m.get(key).copied()))
            .unwrap_or_default()
            .to_string()
    };

    let cn = get_field("CN", &data.leaf_cert.subject.cn);
    let subject_alt_name = &data.leaf_cert.extensions.subject_alt_name;

    // Find domain
    let all_domains = &data.leaf_cert.all_domains;
    let domain = all_domains.first().cloned().unwrap_or_else(|| cn.clone());

    // Collect unique hostnames from subject_alt_name, all_domains and CN.
    // Vec<&str> + sort/dedup is cheaper than a HashSet<String>: no per-name
    // String allocation and no hashing, and output order is the same.
    let mut hostnames: Vec<&str> = Vec::with_capacity(all_domains.len() + 4);
    // Extract from subject_alt_name
    if let Some(san) = subject_alt_name.as_ref() {
        for entry in san.split(',') {
            let entry = entry.trim();
            if let Some(host) = entry.strip_prefix("DNS:") {
                hostnames.push(host);
            } else if let Some(ip) = entry.strip_prefix("IP Address:") {
                hostnames.push(ip);
            }
        }
    }
    // Add all domains (including IPs) from all_domains
    for d in all_domains {
        hostnames.push(d);
    }
    // Add CN if present and not already in the list
    if !cn.is_empty() {
        hostnames.push(&cn);
    }
    hostnames.sort_unstable();
    hostnames.dedup();
    let hostnames_json = serde_json::to_string(&hostnames).unwrap();

    let domain = domain
        .strip_prefix("*.")
        .map_or(domain.clone(), |s| s.to_string());

    // Only set tld/root_domain when the chosen domain is a real hostname,
    // not an IP literal or empty (publicsuffix lookups on IPs return junk).
    // tld stays the last label (not list.suffix()): existing rows use that
    // semantics and it is what `%.de`-style searches need - a real-suffix
    // value would hide x.co.uk from %.uk searches.
    let (tld, root_domain) = if !domain.is_empty() && !is_ip(&domain) {
        let tld = domain.rsplit('.').next().unwrap_or("").to_string();
        let root_domain = match list.domain(domain.as_bytes()) {
            Some(d) => std::str::from_utf8(d.as_bytes()).unwrap_or("").to_string(),
            None => "".to_string(),
        };
        (tld, root_domain)
    } else {
        ("".to_string(), "".to_string())
    };

    CertificateRow {
        cert_index: data.cert_index,
        cert_link: data.cert_link.clone(),
        fingerprint: data.leaf_cert.fingerprint.clone(),
        not_after: data.leaf_cert.not_after,
        not_before: data.leaf_cert.not_before,
        serial_number: data.leaf_cert.serial_number.clone(),
        c: get_field("C", &data.leaf_cert.subject.c),
        cn,
        l: get_field("L", &data.leaf_cert.subject.l),
        o: get_field("O", &data.leaf_cert.subject.o),
        ou: get_field("OU", &data.leaf_cert.subject.ou),
        st: get_field("ST", &data.leaf_cert.subject.st),
        aggregated: data
            .leaf_cert
            .subject
            .aggregated
            .clone()
            .unwrap_or_default(),
        email_address: get_field("emailAddress", &data.leaf_cert.subject.email_address),
        domain,
        hostnames: hostnames_json,
        tld,
        root_domain,
        authority_info_access: data
            .leaf_cert
            .extensions
            .authority_info_access
            .clone()
            .unwrap_or_default(),
        authority_key_identifier: data
            .leaf_cert
            .extensions
            .authority_key_identifier
            .clone()
            .unwrap_or_default(),
        basic_constraints: data
            .leaf_cert
            .extensions
            .basic_constraints
            .clone()
            .unwrap_or_default(),
        certificate_policies: data
            .leaf_cert
            .extensions
            .certificate_policies
            .clone()
            .unwrap_or_default(),
        ctl_signed_certificate_timestamp: data
            .leaf_cert
            .extensions
            .ctl_signed_certificate_timestamp
            .clone()
            .unwrap_or_default(),
        extended_key_usage: data
            .leaf_cert
            .extensions
            .extended_key_usage
            .clone()
            .unwrap_or_default(),
        key_usage: data
            .leaf_cert
            .extensions
            .key_usage
            .clone()
            .unwrap_or_default(),
        subject_alt_name: data
            .leaf_cert
            .extensions
            .subject_alt_name
            .clone()
            .unwrap_or_default(),
        subject_key_identifier: data
            .leaf_cert
            .extensions
            .subject_key_identifier
            .clone()
            .unwrap_or_default(),
        signature_algorithm: data
            .leaf_cert
            .signature_algorithm
            .clone()
            .unwrap_or_default(),
        issuer: issuer_dn(&data.leaf_cert.issuer),
    }
}

// issuer_dn renders the issuer subject as the same "/K=V" aggregated form
// the parser emits for the leaf subject - aggregated is authoritative when
// present, otherwise the DN is composed from the individual fields.
fn issuer_dn(issuer: &Option<Subject>) -> String {
    let Some(s) = issuer else {
        return String::new();
    };
    if let Some(agg) = s.aggregated.as_deref() {
        return agg.to_string();
    }
    let mut dn = String::new();
    for (k, v) in [
        ("C", &s.c),
        ("CN", &s.cn),
        ("L", &s.l),
        ("O", &s.o),
        ("OU", &s.ou),
        ("ST", &s.st),
        ("emailAddress", &s.email_address),
    ] {
        if let Some(v) = v.as_deref() {
            if !v.is_empty() {
                dn.push('/');
                dn.push_str(k);
                dn.push('=');
                dn.push_str(v);
            }
        }
    }
    dn
}

pub async fn batch_records(
    mut ws_read_channel: tokio::sync::mpsc::Receiver<String>,
    batch_queue: tokio::sync::mpsc::Sender<Vec<TransparencyRecord>>,
    batch_size: usize,
    max_batch_age: Duration,
) {
    // Timeout flushes usually ship far fewer records than batch_size, so cap
    // the pre-allocation instead of reserving e.g. 50k slots on every swap.
    let mut message_buffer: Vec<TransparencyRecord> = Vec::with_capacity(batch_size.min(8192));
    let flush_deadline = tokio::time::sleep(max_batch_age);
    tokio::pin!(flush_deadline);

    loop {
        tokio::select! {
            message = ws_read_channel.recv() => {
                let Some(message) = message else { break };
                let record: TransparencyRecord = match serde_json::from_str(&message) {
                    Ok(rec) => rec,
                    Err(e) => {
                        log::warn!("Failed to parse JSON: {e}");
                        continue;
                    }
                };
                message_buffer.push(record);
                if message_buffer.len() >= batch_size {
                    log::info!("Batching up {} records", message_buffer.len());
                    if batch_queue
                        .send(std::mem::replace(
                            &mut message_buffer,
                            Vec::with_capacity(batch_size.min(8192)),
                        ))
                        .await
                        .is_err()
                    {
                        log::warn!("Batch queue send failed in batch_records");
                        return;
                    }
                    flush_deadline.as_mut().reset(tokio::time::Instant::now() + max_batch_age);
                }
            }
            _ = &mut flush_deadline, if !message_buffer.is_empty() => {
                log::info!("Batching up {} records (timeout)", message_buffer.len());
                if batch_queue
                    .send(std::mem::replace(
                        &mut message_buffer,
                        Vec::with_capacity(batch_size.min(8192)),
                    ))
                    .await
                    .is_err()
                {
                    log::warn!("Batch queue send failed in batch_records");
                    return;
                }
                flush_deadline.as_mut().reset(tokio::time::Instant::now() + max_batch_age);
            }
        }
    }

    if !message_buffer.is_empty() {
        let _ = batch_queue.send(message_buffer).await;
    }
}
