use std::{
    collections::HashSet,
    sync::{Arc, atomic::AtomicBool},
};

use aho_corasick::AhoCorasick;
use http_body_util::combinators::BoxBody;
use hyper::body::Bytes;
use hyper::header::*;
use hyper_util::{client::legacy::Client, rt::TokioExecutor};

pub struct AppState {
    pub target_url: String,
    pub client:
        Client<hyper_util::client::legacy::connect::HttpConnector, BoxBody<Bytes, hyper::Error>>,
    pub hop_headers_list: HashSet<HeaderName>,
    pub scanner: Arc<AhoCorasick>,
    pub is_backend_up: Arc<AtomicBool>,
    pub health_url: String,
    pub faillback: Arc<&'static str>,
}
impl AppState {
    pub fn new(url: &str) -> Self {
        let patterns = [
            "union select",
            "select * from",
            "insert into",
            "drop table",
            "drop database",
            "order by",
            "group by",
            "having 1=1",
            "or 1=1",
            "waitfor delay",
            "exec xp_",
            "<script>",
            "</script>",
            "javascript:",
            "onerror=",
            "onload=",
            "onclick=",
            "alert(",
            "eval(",
            "document.cookie",
            "document.location",
            "String.fromCharCode",
            "../",
            "..\\",
            "/etc/passwd",
            "/etc/shadow",
            "/etc/group",
            "/etc/hosts",
            "windows/system32",
            "boot.ini",
            "bin/bash",
            "bin/sh",
            "curl ",
            "wget ",
            "python ",
            "perl ",
            "phpinfo()",
            "system(",
            "passthru(",
            "exec(",
            "spawn(",
            "$where",
            "$regex",
            "{\"id\":",
            "{{",
            "{%",
        ];
        AppState {
            target_url: url.to_string(),
            client: Client::builder(TokioExecutor::new()).build_http(),
            hop_headers_list: HashSet::from([
                CONNECTION,
                TRANSFER_ENCODING,
                TE,
                TRAILER,
                UPGRADE,
                PROXY_AUTHORIZATION,
                PROXY_AUTHENTICATE,
            ]),
            scanner: Arc::new(
                AhoCorasick::builder()
                    .ascii_case_insensitive(true)
                    .build(&patterns)
                    .expect("failed to build aho-corasick scanner"),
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
            is_backend_up: Arc::new(AtomicBool::new(false)),
            health_url: format!("{}/health", url),
        }
    }
}
