mod ffi;
mod proxy;
mod redis;
use crate::ffi::{c_scan_ffi, normalise_buffer};
use crate::proxy::AppState;
use bytes::BytesMut;
use futures_util::StreamExt;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::header::{COOKIE, HOST, REFERER, USER_AGENT};
use hyper::{
    HeaderMap, Request, Response,
    body::Incoming,
    header::{CONNECTION, HeaderName, HeaderValue},
    server::conn::http1,
    service::service_fn,
};
use hyper::{Method, StatusCode};
use hyper_util::rt::TokioIo;
use std::sync::atomic::Ordering;
use std::{collections::HashSet, net::SocketAddr, sync::Arc};
use tokio::net::TcpListener;
use tokio::time::{Duration, timeout};

type GenericError = Box<dyn std::error::Error + Send + Sync>;

fn hop_by_hop_header_remover(
    mut headers: HeaderMap<HeaderValue>,
    hop_list: &HashSet<HeaderName>,
) -> HeaderMap<HeaderValue> {
    if let Some(connection) = headers.clone().get(CONNECTION) {
        if let Ok(conn) = connection.to_str() {
            for token in conn.split(',') {
                if let Ok(name) = HeaderName::from_bytes(token.trim().as_bytes()) {
                    headers.remove(name);
                }
            }
        }
    }

    headers.remove(CONNECTION);
    headers.remove(HOST);
    for i in hop_list {
        headers.remove(i);
    }
    headers
}

fn to_box_body<T: Into<Bytes>>(chunk: T) -> BoxBody<Bytes, hyper::Error> {
    Full::new(chunk.into())
        .map_err(|never| match never {})
        .boxed()
}

fn aho_scan<T: Into<BytesMut>>(state: &Arc<AppState>, pattern: T) -> bool {
    state
        .scanner
        .load()
        .find_iter(&pattern.into())
        .next()
        .is_some()
}

async fn proxy_handler(
    req: Request<Incoming>,
    state: Arc<AppState>,
) -> Result<Response<BoxBody<Bytes, hyper::Error>>, GenericError> {
    println!("{:?}", state.max_header_size);
    if !state.is_backend_up.load(Ordering::Relaxed) {
        return Ok(Response::builder()
            .status(StatusCode::SERVICE_UNAVAILABLE)
            .body(to_box_body("Backend is currently undergoing maintenance."))?);
    }
    let (parts, mut body_stream) = req.into_parts();
    let raw_body = match state.check_body_size(&mut body_stream).await {
        Ok(b) => b,
        Err(code) => {
            return Ok(Response::builder()
                .status(code)
                .body(to_box_body("Body Size Is Greater Than Maximum Allowed"))?);
        }
    };
    if state.check_header_len(&parts.headers) {
        return Ok(Response::builder()
            .status(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE)
            .body(to_box_body(
                "Number of headers is more that maximum header list",
            ))?);
    }

    if state.check_header_size(&parts.headers) {
        return Ok(Response::builder()
            .status(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE)
            .body(to_box_body(
                "size of headers is more than maximum header size",
            ))?);
    }

    let target = format!(
        "{}{}",
        &state.target_url,
        parts
            .uri
            .path_and_query()
            .map(|pq| pq.as_str())
            .unwrap_or("")
    );
    let mut builder = Request::builder().method(parts.method).uri(target.clone());
    let mut header_buffer = BytesMut::new();

    for (name, value) in parts.headers.iter() {
        header_buffer.extend_from_slice(name.as_str().as_bytes());
        header_buffer.extend_from_slice(b":");
        header_buffer.extend_from_slice(value.as_bytes());
        header_buffer.extend_from_slice(b"\n");
    }
    let h_buffer = normalise_buffer(&mut header_buffer);
    if c_scan_ffi(&h_buffer) {
        if aho_scan(&state, h_buffer) {
            return Ok(Response::builder()
                .status(StatusCode::FORBIDDEN)
                .body(to_box_body("Blocked by WAF"))?);
        }
    }
    let mut cookie_buffer = BytesMut::new();
    let decoded_target = urlencoding::decode(&target).unwrap_or_else(|_| target.as_str().into());

    if let Some(headers) = builder.headers_mut() {
        *headers = hop_by_hop_header_remover(parts.headers.clone(), &state.hop_headers_list.load());
    }
    if let Some(v) = parts.headers.get(COOKIE) {
        cookie_buffer.extend_from_slice(v.as_bytes());
    }

    if let Some(v) = parts.headers.get(REFERER) {
        cookie_buffer.extend_from_slice(v.as_bytes());
    }

    if let Some(v) = parts.headers.get(USER_AGENT) {
        cookie_buffer.extend_from_slice(v.as_bytes());
    }
    cookie_buffer.extend_from_slice(decoded_target.as_bytes());
    let c_buffer = normalise_buffer(&mut cookie_buffer);
    if c_scan_ffi(&c_buffer) {
        if aho_scan(&state, c_buffer) {
            return Ok(Response::builder()
                .status(StatusCode::FORBIDDEN)
                .body(to_box_body("Blocked by WAF"))?);
        }
    }
    let mut body_url_buffer = BytesMut::new();
    body_url_buffer.extend_from_slice(&raw_body);
    let mut b_buffer = normalise_buffer(&mut body_url_buffer);
    if c_scan_ffi(&mut b_buffer) {
        if aho_scan(&state, b_buffer) {
            return Ok(Response::builder()
                .status(StatusCode::FORBIDDEN)
                .body(to_box_body("Blocked by WAF"))?);
        }
    }

    let proxy_req = builder.body(to_box_body(raw_body))?;

    let res = timeout(Duration::from_secs(5), state.client.request(proxy_req)).await?;
    match res {
        Ok(res) => {
            let (res_parts, res_body) = res.into_parts();

            let boxed_res_body = res_body.map_err(|e| e).boxed();

            Ok(Response::from_parts(res_parts, boxed_res_body))
        }
        Err(_) => {
            let response = Response::builder()
                .header("Content-Type", "text/html; charset=utf-8")
                .status(StatusCode::GATEWAY_TIMEOUT)
                .body(to_box_body(state.faillback.clone().as_bytes()))
                .unwrap();
            Ok(response)
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), GenericError> {
    let addr = SocketAddr::from(([127, 0, 0, 1], 3000));
    let listener = TcpListener::bind(addr).await?;
    let target_url = "http://127.0.0.1:4000";
    let rc = redis::connect_to_redis_multiplex("redis://localhost:6379").await?;
    let state = Arc::new(AppState::new(target_url));

    let rc_pub = redis::get_redis_client("redis://localhost:6379").await?;
    let mut pub_sub = rc_pub.get_async_pubsub().await?;
    pub_sub.subscribe("rules").await?;

    let update_thread_state = state.clone();
    tokio::spawn(async move {
        let mut stream = pub_sub.on_message();
        while let Some(msg) = stream.next().await {
            if let Ok(payload) = msg.get_payload::<String>() {
                update_thread_state.update_state(payload, rc.clone()).await;
            }
        }
    });

    println!("Proxy listening on http://{}", addr);
    let health_service_state = state.clone();
    tokio::spawn(async move {
        loop {
            let health_request = Request::builder()
                .method(Method::GET)
                .uri(health_service_state.health_url.clone())
                .body(to_box_body(""))
                .unwrap();
            let is_up = timeout(
                Duration::from_secs(5),
                health_service_state.client.request(health_request),
            )
            .await
            .is_ok();

            if !is_up {
                health_service_state
                    .is_backend_up
                    .store(false, Ordering::Relaxed);
            } else if is_up {
                health_service_state
                    .is_backend_up
                    .store(true, Ordering::Relaxed);
            }

            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });
    loop {
        let (stream, _) = listener.accept().await?;
        let io = TokioIo::new(stream);
        let main_loop_state = state.clone();
        tokio::task::spawn(async move {
            if let Err(err) = http1::Builder::new()
                .serve_connection(
                    io,
                    service_fn(move |req| proxy_handler(req, main_loop_state.clone())),
                )
                .await
            {
                println!("Error serving connection: {:?}", err);
            }
        });
    }
}

// // TODO : HTTPS Relsolution
