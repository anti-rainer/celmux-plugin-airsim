// Copyright (c) 2026 anti-rainer
// SPDX-License-Identifier: MIT

//! The two things talking to APNs needs and std does not have: an HTTP/2 client
//! over TLS, and an ES256 signature.
//!
//! Both are deliberately small. The plugin is otherwise synchronous - every other
//! socket in it is a blocking `TcpStream` - so rather than turn the whole process
//! async, each push spins up a single-threaded runtime, does its one request, and
//! lets the runtime die. A push happens when a call arrives, not in a loop, so the
//! cost of standing a runtime up is paid a few times an hour at most and buys a
//! much smaller surface than threading async through the rest of the plugin.
//!
//! HTTP/2 is not a choice here: Apple answers HTTP/1.1 with a protocol error, so
//! `h2` and its runtime are the price of the feature.

use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;

use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use p256::pkcs8::DecodePrivateKey;
use rustls::ClientConfig;
use rustls::pki_types::ServerName;

/// What APNs answered.
pub struct Response {
    pub status: u16,
    /// The response body, which for a rejection is `{"reason": "..."}`.
    pub body: Vec<u8>,
    /// The `apns-id` header, for correlating with Apple's own logs.
    pub apns_id: String,
}

/// Send one request to an APNs host.
///
/// Blocking by design: the caller is a thread that wants an answer before it
/// returns, and there is no other work for it to do meanwhile.
pub fn post(
    host: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<Response, String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("无法创建运行时: {error}"))?;
    runtime.block_on(async move {
        tokio::time::timeout(
            Duration::from_secs(20),
            post_async(host, path, headers, body),
        )
        .await
        .map_err(|_| "APNs 请求超时".to_owned())?
    })
}

async fn post_async(
    host: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<Response, String> {
    let tls = Arc::new(tls_config()?);
    let server_name =
        ServerName::try_from(host.to_owned()).map_err(|error| format!("主机名无效: {error}"))?;
    let tcp = tokio::net::TcpStream::connect((host, 443))
        .await
        .map_err(|error| format!("无法连接 {host}: {error}"))?;
    // Nagle would add up to 40 ms to a push whose whole point is arriving now.
    let _ = tcp.set_nodelay(true);
    let connector = tokio_rustls::TlsConnector::from(tls);
    let stream = connector
        .connect(server_name, tcp)
        .await
        .map_err(|error| format!("TLS 握手失败: {error}"))?;

    // `h2` wants an `AsyncRead + AsyncWrite` that it owns; the connection future
    // must be driven concurrently with the request, so it is spawned.
    let (mut client, connection) = h2::client::handshake(stream)
        .await
        .map_err(|error| format!("HTTP/2 握手失败: {error}"))?;
    tokio::spawn(async move {
        // The error is not actionable here: every request reports its own failure,
        // and the connection dying only means the next push dials again.
        let _ = connection.await;
    });

    let mut request = http::Request::builder()
        .method(http::Method::POST)
        .uri(format!("https://{host}{path}"))
        .body(())
        .map_err(|error| format!("无法构造请求: {error}"))?;
    for (name, value) in headers {
        request.headers_mut().insert(
            http::header::HeaderName::try_from(*name)
                .map_err(|error| format!("请求头名无效 {name}: {error}"))?,
            http::header::HeaderValue::try_from(*value)
                .map_err(|error| format!("请求头值无效: {error}"))?,
        );
    }
    let (response, mut send) = client
        .send_request(request, false)
        .map_err(|error| format!("无法发送请求: {error}"))?;
    send.send_data(bytes::Bytes::copy_from_slice(body), true)
        .map_err(|error| format!("无法发送正文: {error}"))?;

    let response = response
        .await
        .map_err(|error| format!("未收到响应: {error}"))?;
    let status = response.status().as_u16();
    let apns_id = response
        .headers()
        .get("apns-id")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let mut body_stream = response.into_body();
    let mut collected = Vec::new();
    while let Some(chunk) = body_stream.data().await {
        let chunk = chunk.map_err(|error| format!("读取响应失败: {error}"))?;
        collected.extend_from_slice(&chunk);
        let _ = body_stream.flow_control().release_capacity(chunk.len());
    }
    Ok(Response {
        status,
        body: collected,
        apns_id,
    })
}

/// Post JSON to an arbitrary URL over HTTP/1.1.
///
/// Separate from [`post`], which is HTTP/2 because APNs requires it. A relay may
/// be either an ordinary HTTPS endpoint or a plain-HTTP loopback port, and
/// standing a TLS stack up to talk to this process's own listener would be work
/// for nothing - so that case does not use a socket at all.
pub fn post_json(url: &str, body: &Value) -> Result<crate::relay_agent::Reply, String> {
    // HTTPS only, with no exception for loopback. The body carries the phone's
    // `device_secret`, and a plaintext path would exist only so this process could
    // talk to itself - which it does not do: when the relay is this plugin's own,
    // the event is dispatched in-process and never becomes a socket.
    if !url.starts_with("https://") {
        return Err(format!("relay 地址必须是 https://: {url}"));
    }
    let payload = serde_json::to_vec(body).map_err(|error| error.to_string())?;
    let text = post_https_1(url, &payload)?;
    let body = if text.trim().is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&text).unwrap_or(Value::String(text))
    };
    Ok(crate::relay_agent::Reply { status: 200, body })
}

/// An HTTPS POST over HTTP/1.1, for an external relay.
///
/// One request, one answer. A 3xx is reported as a failure rather than followed:
/// the body carries the phone's `device_secret`, so a redirect would hand that
/// credential to whatever address the answer names - which is why the operator
/// has to configure the final `https://` address instead.
fn post_https_1(url: &str, payload: &[u8]) -> Result<String, String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| "不是 https 地址".to_owned())?;
    let (authority, path) = match rest.split_once('/') {
        Some((authority, path)) => (authority, format!("/{path}")),
        None => (rest, "/".to_owned()),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (
            host.to_owned(),
            port.parse::<u16>().map_err(|_| "端口无效".to_owned())?,
        ),
        None => (authority.to_owned(), 443),
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("无法创建运行时: {error}"))?;
    runtime.block_on(async move {
        tokio::time::timeout(Duration::from_secs(20), async move {
            let tls = Arc::new(tls_config()?);
            let server_name = ServerName::try_from(host.clone())
                .map_err(|error| format!("主机名无效: {error}"))?;
            let tcp = tokio::net::TcpStream::connect((host.as_str(), port))
                .await
                .map_err(|error| format!("无法连接 relay: {error}"))?;
            let _ = tcp.set_nodelay(true);
            let stream = tokio_rustls::TlsConnector::from(tls)
                .connect(server_name, tcp)
                .await
                .map_err(|error| format!("TLS 握手失败: {error}"))?;
            let mut stream = stream;
            exchange(&mut stream, authority, &path, payload).await
        })
        .await
        .map_err(|_| "relay 请求超时".to_owned())?
    })
}

/// Send one HTTP/1.1 request on an established connection and read the answer.
///
/// Split from the TLS setup so the framing can be exercised without a socket: it
/// is the part that decides whether a 3xx becomes an error, and the part that
/// must never write a second request.
async fn exchange<S>(
    stream: &mut S,
    authority: &str,
    path: &str,
    payload: &[u8],
) -> Result<String, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: {authority}\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    stream
        .write_all(head.as_bytes())
        .await
        .map_err(|error| format!("发送事件失败: {error}"))?;
    stream
        .write_all(payload)
        .await
        .map_err(|error| format!("发送事件失败: {error}"))?;
    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .await
        .map_err(|error| format!("读取 relay 响应失败: {error}"))?;
    reply_of(&String::from_utf8_lossy(&raw))
}

/// The body of a 2xx answer, or why the relay's answer is a failure.
///
/// A redirect is a failure and not a step: following one would re-send a request
/// holding a device credential to an address nobody configured, so the answer is
/// reported with its status and `Location` and left alone.
fn reply_of(text: &str) -> Result<String, String> {
    let status = text
        .split("\r\n")
        .next()
        .unwrap_or_default()
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or(0);
    if (300..400).contains(&status) {
        let location = header(text, "location");
        return Err(if location.is_empty() {
            format!("relay 返回重定向 HTTP {status}，不跟随重定向，请填写最终的 https 地址")
        } else {
            format!(
                "relay 返回重定向 HTTP {status}（Location: {location}），不跟随重定向，请填写最终的 https 地址"
            )
        });
    }
    if !(200..300).contains(&status) {
        return Err(format!("relay 拒绝事件: HTTP {status}"));
    }
    let raw = text
        .split_once("\r\n\r\n")
        .map(|(_, body)| body.to_owned())
        .unwrap_or_default();
    if header(text, "transfer-encoding")
        .to_ascii_lowercase()
        .contains("chunked")
    {
        Ok(decode_chunked(&raw))
    } else {
        Ok(raw)
    }
}

/// Undo HTTP/1.1 chunked transfer coding.
///
/// A relay behind Cloudflare often answers `Transfer-Encoding: chunked` with no
/// Content-Length. Leaving the chunk framing in the body makes the JSON parse
/// fail, which on the command-pull path looks exactly like a relay with no
/// commands.
fn decode_chunked(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut position = 0_usize;
    while position < bytes.len() {
        let Some(offset) = bytes[position..]
            .windows(2)
            .position(|pair| pair == b"\r\n")
        else {
            break;
        };
        let line = String::from_utf8_lossy(&bytes[position..position + offset]);
        let size_text = line.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_text, 16) else {
            break;
        };
        position += offset + 2;
        if size == 0 || position + size > bytes.len() {
            break;
        }
        decoded.extend_from_slice(&bytes[position..position + size]);
        position += size;
        if bytes[position..].starts_with(b"\r\n") {
            position += 2;
        }
    }
    String::from_utf8_lossy(&decoded).into_owned()
}

/// One response header, lower-cased name, empty when it was not sent.
fn header(text: &str, name: &str) -> String {
    text.lines()
        .skip(1)
        .take_while(|line| !line.trim().is_empty())
        .filter_map(|line| line.split_once(':'))
        .find(|(key, _)| key.trim().eq_ignore_ascii_case(name))
        .map(|(_, value)| value.trim().to_owned())
        .unwrap_or_default()
}

/// A TLS configuration trusting the public roots.
///
/// Apple's hosts are ordinary public certificates; there is nothing to pin and no
/// private CA to trust, so the bundled webpki roots are the whole story and the
/// plugin needs no filesystem CA store.
fn tls_config() -> Result<ClientConfig, String> {
    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    Ok(
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|error| format!("TLS 版本配置失败: {error}"))?
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// Sign `input` with the operator's ES256 key.
///
/// The signature is the fixed 64-byte `r || s` form JWS requires, not the DER
/// encoding `p256` produces by default: Apple rejects DER with a decode error that
/// says nothing useful about the cause.
pub fn es256_sign(key_pem: &str, input: &[u8]) -> Result<Vec<u8>, String> {
    let key = SigningKey::from_pkcs8_pem(key_pem)
        .map_err(|error| format!("p8 不是有效的 EC 私钥: {error}"))?;
    let signature: Signature = key.sign(input);
    Ok(signature.to_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Answer bytes as a relay would send them, terminated the way a
    /// `Connection: close` response is.
    const REDIRECT: &str = "HTTP/1.1 302 Found\r\nLocation: https://elsewhere.example.com/v1/events/call\r\nContent-Length: 0\r\n\r\n";

    /// A chunked relay answer must be decoded before JSON parsing.
    #[test]
    fn a_chunked_body_is_decoded_before_parsing() {
        let response = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{\"a\":\r\n3\r\n 1}\r\n0\r\n\r\n";
        let body = super::reply_of(response).expect("2xx");
        assert_eq!(body, "{\"a\": 1}");
    }

    /// A redirect is refused, and the answer says which address the relay wanted
    /// to hand the request to - that address is what the operator has to
    /// configure when it is the one they meant.
    #[test]
    fn a_redirect_is_an_error_that_names_its_target() {
        let error = reply_of(REDIRECT).expect_err("3xx 必须报错");
        assert!(error.contains("302"), "{error}");
        assert!(
            error.contains("https://elsewhere.example.com"),
            "跳转目标要报出来: {error}"
        );
        assert!(error.contains("不跟随重定向"), "{error}");
        // Every redirect status, not only the two a proxy usually emits.
        for status in [301, 303, 307, 308] {
            let answer = REDIRECT.replace("302", &status.to_string());
            let error = reply_of(&answer).expect_err("3xx 必须报错");
            assert!(error.contains(&status.to_string()), "{error}");
        }
    }

    /// A 3xx with no `Location` is still refused, which is the case a proxy sends
    /// when it wants the client to guess.
    #[test]
    fn a_redirect_without_a_location_is_still_refused() {
        let error = reply_of("HTTP/1.1 307 Temporary Redirect\r\nContent-Length: 0\r\n\r\n")
            .expect_err("没有 Location 也是 3xx");
        assert!(error.contains("307"), "{error}");
        assert!(!error.contains("Location:"), "{error}");
    }

    /// The status line is what decides, not a body that happens to look like one:
    /// a 2xx carrying a redirect-shaped body is an acceptance.
    #[test]
    fn only_the_status_line_decides() {
        let answer =
            "HTTP/1.1 202 Accepted\r\nContent-Type: text/plain\r\n\r\n{\"status\":\"302\"}";
        assert_eq!(reply_of(answer).as_deref(), Ok("{\"status\":\"302\"}"));
        let rejection = reply_of("HTTP/1.1 400 Bad Request\r\n\r\n{\"error\":\"nope\"}")
            .expect_err("4xx 必须报错");
        assert!(rejection.contains("400"), "{rejection}");
    }

    /// The request is written once and never re-sent after a redirect.
    ///
    /// A second request would carry the same `device_secret` to whatever address
    /// the answer named, so this counts what actually reached the wire rather than
    /// trusting the reply parsing alone.
    #[test]
    fn a_redirect_is_answered_once_and_never_resent() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let (mut client, mut server) = tokio::io::duplex(16 * 1024);
            server.write_all(REDIRECT.as_bytes()).await.unwrap();
            // Half close: the client's read ends at the end of this answer, the
            // way a real `Connection: close` response does.
            server.shutdown().await.unwrap();
            let outcome =
                exchange(&mut client, "relay.example.com", "/v1/events/call", b"{}").await;
            drop(client);
            let mut written = Vec::new();
            server.read_to_end(&mut written).await.unwrap();
            let request = String::from_utf8_lossy(&written);
            assert_eq!(
                request.matches("POST ").count(),
                1,
                "跳转不得重发请求，实际写出: {request}"
            );
            let error = outcome.expect_err("3xx 必须报错");
            assert!(error.contains("302"), "{error}");
        });
    }
}
