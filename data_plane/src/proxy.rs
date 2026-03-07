use std::{
    collections::HashSet,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicI64, AtomicU8, AtomicU32, Ordering},
    },
};

use aho_corasick::AhoCorasick;
use arc_swap::ArcSwap;
use bytes::BytesMut;
use http_body_util::{BodyExt, combinators::BoxBody};
use hyper::header::*;
use hyper::{
    StatusCode,
    body::{Bytes, Incoming},
};
use hyper_util::{client::legacy::Client, rt::TokioExecutor};
use quanta::Clock;
use redis::AsyncCommands;

use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::registry::Registry;
use prometheus_client::{
    encoding::{EncodeLabelSet, EncodeLabelValue},
    metrics::histogram::Histogram,
};
use std::sync::atomic::AtomicU64;

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct ProxyLabels {
    pub method: String,
    pub status: u16,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct SecurityLabels {
    pub threat_type: ThreatType,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelValue)]
pub enum ThreatType {
    SecurityViolation,
    Timeout,
    BackendDown,
    PayloadTooLarge,
    HeaderOverflow,
}
#[derive(Debug)]
pub struct Metrics {
    // --- 1. Traffic & Throughput (The Basics) ---
    pub http_requests_total: Family<ProxyLabels, Counter>,
    pub active_connections: Gauge<i64, AtomicI64>,

    // --- 2. Security & Threat Intel (The "WAF" part) ---
    pub security_violations_total: Family<SecurityLabels, Counter>,
    pub pattern_count: Gauge<u64, AtomicU64>,

    // --- 3. Latency & Performance (The "Blame" metrics) ---
    // Must-Have: Measures time spent ONLY in your WAF logic (FFI + Aho-Corasick)
    pub waf_processing_duration_seconds: Family<SecurityLabels, Histogram>,

    // Must-Have: Measures time spent waiting for the backend
    pub backend_response_duration_seconds: Family<ProxyLabels, Histogram>,

    // --- 4. Reliability & Upstream Health ---
    pub backend_status: Gauge<u64, AtomicU64>, // 1 for UP, 0 for DOWN

    // --- 5. Saturation & Resource Usage ---
    pub request_size_bytes: Histogram, // Must-Have: Identify large payload attacks
    pub scanner_memory_usage_bytes: Gauge<u64, AtomicU64>, // Good-to-Have: AC scanners can be huge
}

#[derive(Debug)]
pub struct AppState {
    pub target_url: String,
    pub health_url: String,
    pub client:
        Client<hyper_util::client::legacy::connect::HttpConnector, BoxBody<Bytes, hyper::Error>>,

    pub patterns: ArcSwap<Vec<String>>,
    pub scanner: ArcSwap<AhoCorasick>,

    pub hop_headers_list: ArcSwap<HashSet<HeaderName>>,

    pub max_header_list: AtomicU8,
    pub max_header_size: AtomicU32,
    pub max_headers_size: AtomicU32,
    pub max_payload_size: AtomicU32,

    pub is_backend_up: Arc<AtomicBool>,
    pub faillback: Arc<&'static str>,
    pub metrics: Arc<Metrics>,
    pub registry: Arc<Registry>,
    pub clock: Arc<Clock>,
}
impl AppState {
    pub fn new(url: &str) -> Self {
        let patterns = [
            "union select".to_string(),
            "select * from".to_string(),
            "insert into".to_string(),
            "drop table".to_string(),
            "drop database".to_string(),
            "order by".to_string(),
            "group by".to_string(),
            "having 1=1".to_string(),
            "or 1=1".to_string(),
            "waitfor delay".to_string(),
            "exec xp_".to_string(),
            "<script>".to_string(),
            "</script>".to_string(),
            "javascript:".to_string(),
            "onerror=".to_string(),
            "onload=".to_string(),
            "onclick=".to_string(),
            "alert(".to_string(),
            "eval(".to_string(),
            "document.cookie".to_string(),
            "document.location".to_string(),
            "String.fromCharCode".to_string(),
            "../".to_string(),
            "..\\".to_string(),
            "/etc/passwd".to_string(),
            "/etc/shadow".to_string(),
            "/etc/group".to_string(),
            "/etc/hosts".to_string(),
            "windows/system32".to_string(),
            "boot.ini".to_string(),
            "bin/bash".to_string(),
            "bin/sh".to_string(),
            "curl ".to_string(),
            "wget ".to_string(),
            "python ".to_string(),
            "perl ".to_string(),
            "phpinfo()".to_string(),
            "system(".to_string(),
            "passthru(".to_string(),
            "exec(".to_string(),
            "spawn(".to_string(),
            "$where".to_string(),
            "$regex".to_string(),
            "{\"id\":".to_string(),
            "{{".to_string(),
            "{%".to_string(),
            "${jndi:".to_string(),
            "jndi:ldap".to_string(),
            "jndi:rmi".to_string(),
            "jndi:dns".to_string(),
            "jndi:nis".to_string(),
            "jndi:iiop".to_string(),
            "jndi:corba".to_string(),
            "jndi:nds".to_string(),
            "jndi:http".to_string(),
            "jndi:ldaps".to_string(),
            "${".to_string(),
            "#{".to_string(),
            "*{".to_string(),
            "mvel:".to_string(),
            "ognl:".to_string(),
            "getruntime".to_string(),
            "getclass".to_string(),
            "getmethod".to_string(),
            "base64.to_string(),".to_string(),
            "srcdoc=".to_string(),
            "onmouseover".to_string(),
            "onfocus".to_string(),
            "onscroll".to_string(),
            "onwheel".to_string(),
            "ontoggle".to_string(),
            "autofocus".to_string(),
            "prompt(".to_string(),
            "confirm(".to_string(),
            "settimeout(".to_string(),
            "setinterval(".to_string(),
            "atob(".to_string(),
            "btoa(".to_string(),
            "$gt".to_string(),
            "$ne".to_string(),
            "$in".to_string(),
            "$nin".to_string(),
            "$exists".to_string(),
            "$where".to_string(),
            "$elemMatch".to_string(),
            "/.env".to_string(),
            "/web-inf".to_string(),
            "/meta-inf".to_string(),
            "<?php".to_string(),
            "auto_prepend_file".to_string(),
            "allow_url_include".to_string(),
        ];
        let mut registry = Registry::default();

        let metrics = Metrics {
            http_requests_total: Family::<ProxyLabels, Counter>::default(),
            security_violations_total: Family::<SecurityLabels, Counter>::default(),
            backend_status: Gauge::<u64, AtomicU64>::default(),
            pattern_count: Gauge::<u64, AtomicU64>::default(),

            active_connections: Gauge::<i64, AtomicI64>::default(),
            waf_processing_duration_seconds:
                Family::<SecurityLabels, Histogram>::new_with_constructor(|| {
                    Histogram::new([0.00005, 0.0001, 0.0005, 0.001, 0.005, 0.01, 0.05])
                }),
            backend_response_duration_seconds:
                Family::<ProxyLabels, Histogram>::new_with_constructor(|| {
                    Histogram::new([0.005, 0.01, 0.025, 0.05, 0.1, 0.3, 0.5, 1.0, 3.0])
                }),
            request_size_bytes: Histogram::new([
                512.0,
                1_024.0,
                4_096.0,
                16_384.0,
                65_536.0,
                262_144.0,
                1_048_576.0,
            ]),
            scanner_memory_usage_bytes: Gauge::<u64, AtomicU64>::default(),
        };
        registry.register(
            "proxy_http_requests",
            "Total requests handled",
            metrics.http_requests_total.clone(),
        );

        registry.register(
            "proxy_security_violations",
            "Detected attacks",
            metrics.security_violations_total.clone(),
        );

        registry.register(
            "proxy_backend_up",
            "Backend health status",
            metrics.backend_status.clone(),
        );

        registry.register(
            "proxy_patterns_active",
            "Number of WAF rules loaded",
            metrics.pattern_count.clone(),
        );

        registry.register(
            "proxy_active_connections",
            "Current active connections",
            metrics.active_connections.clone(),
        );

        registry.register(
            "proxy_waf_processing_seconds",
            "Time spent inside WAF inspection",
            metrics.waf_processing_duration_seconds.clone(),
        );

        registry.register(
            "proxy_backend_response_seconds",
            "Time waiting for backend response",
            metrics.backend_response_duration_seconds.clone(),
        );

        registry.register(
            "proxy_request_size_bytes",
            "HTTP request payload size",
            metrics.request_size_bytes.clone(),
        );

        registry.register(
            "proxy_scanner_memory_bytes",
            "Memory usage of Aho-Corasick scanners",
            metrics.scanner_memory_usage_bytes.clone(),
        );
        metrics.pattern_count.set(patterns.len() as u64);
        AppState {
            client: Client::builder(TokioExecutor::new()).build_http(),
            target_url: url.to_string(),
            health_url: format!("{}/health", url),

            patterns: ArcSwap::from_pointee(Vec::from(&patterns)),
            scanner: ArcSwap::new(
                AhoCorasick::builder()
                    .ascii_case_insensitive(true)
                    .build(&patterns)
                    .expect("failed to build aho-corasick scanner")
                    .into(),
            ),
            faillback: Arc::from(
                r#"
    <html>
        <head><title>Service Temporarily Unavailable</title></head>
        <body>
            <h1>504 Gateway Timeout</h1>
            <p>The upstream service did not respond in time.</p>
        </body>
    </html>
    "#,
            ),
            // to change
            hop_headers_list: ArcSwap::from_pointee(HashSet::from([
                CONNECTION,
                TRANSFER_ENCODING,
                TE,
                TRAILER,
                UPGRADE,
                PROXY_AUTHORIZATION,
                PROXY_AUTHENTICATE,
            ])),
            // done
            max_header_list: AtomicU8::from(200),
            max_header_size: AtomicU32::from(8 * 1024),
            max_headers_size: AtomicU32::from(16 * 1024),
            max_payload_size: AtomicU32::from(10 * 1024 * 1024),

            is_backend_up: Arc::new(AtomicBool::new(false)),

            registry: Arc::new(registry),
            metrics: Arc::new(metrics),
            clock: Arc::new(Clock::new()),
        }
    }
    pub fn check_header_len(&self, headers: &HeaderMap) -> bool {
        if headers.len() > self.max_header_list.load(Ordering::Relaxed) as usize {
            true
        } else {
            false
        }
    }

    pub fn check_header_size(&self, headers: &HeaderMap) -> bool {
        let mut total_size: usize = 0;
        for (name, val) in headers.iter() {
            let size = name.as_str().as_bytes().len() + val.as_bytes().len() + 4;
            if size > self.max_header_size.load(Ordering::Relaxed) as usize {
                return true;
            }
            total_size += size;
            if total_size > self.max_headers_size.load(Ordering::Relaxed) as usize {
                return true;
            }
        }
        false
    }

    pub async fn check_body_size(&self, body: &mut Incoming) -> Result<Bytes, StatusCode> {
        let mut size: usize = 0;
        let mut buf = BytesMut::new();
        while let Some(frame) = body.frame().await {
            let frame = match frame {
                Ok(f) => f,
                Err(_) => return Err(StatusCode::PAYLOAD_TOO_LARGE),
            };

            if let Some(data) = frame.data_ref() {
                size = size.saturating_add(data.len());

                if size > self.max_payload_size.load(Ordering::Relaxed) as usize {
                    return Err(StatusCode::PAYLOAD_TOO_LARGE);
                }
                buf.extend_from_slice(data);
            }
        }
        Ok(buf.freeze())
    }
    pub async fn update_state(&self, payload: String, mut con: redis::aio::MultiplexedConnection) {
        let parts: Vec<&str> = payload.split_whitespace().collect();
        match parts.as_slice() {
            ["SET_ALL"] => {
                if let Ok(new_patterns) = con.lrange("rules", 0, -1).await {
                    self.rebuild_scanner(new_patterns)
                }
            }
            ["SET", key] | ["UPDATE", key] => {
                if let Ok(value) = con.hget::<&str, &str, String>("rules", key).await {
                    match *key {
                        "max_payload_size" => {
                            if let Ok(v) = value.parse::<u32>() {
                                self.max_payload_size.store(v, Ordering::SeqCst);
                            }
                        }
                        "max_header_size" => {
                            if let Ok(v) = value.parse::<u32>() {
                                self.max_header_size.store(v, Ordering::SeqCst);
                            }
                        }
                        "max_header_list" => {
                            if let Ok(v) = value.parse::<u8>() {
                                self.max_header_list.store(v, Ordering::SeqCst);
                            }
                        }
                        "max_headers_size" => {
                            if let Ok(v) = value.parse::<u32>() {
                                self.max_headers_size.store(v, Ordering::SeqCst);
                            }
                        }
                        _ => {}
                    }
                }
            }
            ["DEL", key] => {
                println!("Field {} deleted from rules", key);
            }

            _ => println!("Unknown payload: {}", payload),
        }
    }
    fn rebuild_scanner(&self, patterns: Vec<String>) {
        if let Ok(new_scanner) = AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .build(&patterns)
        {
            self.patterns.store(Arc::new(patterns));
            self.scanner.store(Arc::new(new_scanner));
            println!(
                "Scanner rebuilt with {} patterns",
                self.patterns.load().len()
            );
        }
    }
}
