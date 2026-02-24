use std::{
    collections::HashSet,
    sync::{Arc, atomic::AtomicBool},
};

use aho_corasick::AhoCorasick;
use bytes::BytesMut;
use http_body_util::{BodyExt, combinators::BoxBody};
use hyper::header::*;
use hyper::{
    StatusCode,
    body::{Bytes, Incoming},
};
use hyper_util::{client::legacy::Client, rt::TokioExecutor};

pub struct AppState {
    pub target_url: String,
    pub client:
        Client<hyper_util::client::legacy::connect::HttpConnector, BoxBody<Bytes, hyper::Error>>,
    pub hop_headers_list: HashSet<HeaderName>,
    pub max_header_list: u8,
    pub max_header_size: u32,
    pub max_headers_size: u32,
    pub max_payload_size: u32,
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
            "${jndi:",
            "jndi:ldap",
            "jndi:rmi",
            "jndi:dns",
            "jndi:nis",
            "jndi:iiop",
            "jndi:corba",
            "jndi:nds",
            "jndi:http",
            "jndi:ldaps",
            "${",
            "#{",
            "*{",
            "mvel:",
            "ognl:",
            "getruntime",
            "getclass",
            "getmethod",
            "base64,",
            "srcdoc=",
            "onmouseover",
            "onfocus",
            "onscroll",
            "onwheel",
            "ontoggle",
            "autofocus",
            "prompt(",
            "confirm(",
            "settimeout(",
            "setinterval(",
            "atob(",
            "btoa(",
            "$gt",
            "$ne",
            "$in",
            "$nin",
            "$exists",
            "$where",
            "$elemMatch",
            "/.env",
            "/web-inf",
            "/meta-inf",
            "<?php",
            "auto_prepend_file",
            "allow_url_include",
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
            max_header_list: 200,
            max_header_size: 8 * 1024,
            max_headers_size: 16 * 1024,
            max_payload_size: 10 * 1024 * 1024,
        }
    }
    pub fn check_header_len(&self, headers: &HeaderMap) -> bool {
        if headers.len() > self.max_header_list as usize {
            true
        } else {
            false
        }
    }

    pub fn check_header_size(&self, headers: &HeaderMap) -> bool {
        let mut total_size: usize = 0;
        for (name, val) in headers.iter() {
            let size = name.as_str().as_bytes().len() + val.as_bytes().len() + 4;
            if size > self.max_header_size as usize {
                return true;
            }
            total_size += size;
            if total_size > self.max_headers_size as usize {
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

                if size > self.max_payload_size as usize {
                    return Err(StatusCode::PAYLOAD_TOO_LARGE);
                }
                buf.extend_from_slice(data);
            }
        }
        Ok(buf.freeze())
    }
}
