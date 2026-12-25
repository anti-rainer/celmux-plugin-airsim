// Copyright (c) 2026 anti-rainer
// SPDX-License-Identifier: MIT

//! The pairing endpoints.
//!
//! Two routes, both unauthenticated by design - a phone that has not paired has
//! no credential to present. What protects them is the pairing window: it only
//! exists while the operator has one open, it expires, and it refuses a claim
//! that does not decrypt under its 6-digit code.
//!
//! ```text
//! GET  /pair/v1/info    what the window is, and the key to seal a claim to
//! POST /pair/v1/claim   the sealed registration, in exchange for a route proof
//! ```

use std::sync::Arc;

use serde_json::{Value, json};

use crate::agents::Agent;
use crate::http::{Request, Response};
use crate::pairing::{self, Claim};

/// Handle a pairing request. `None` means the path is not a pairing route.
#[cfg(test)]
pub fn handle(
    agent: &Arc<Agent>,
    ports: &crate::control::Ports,
    request: &Request,
) -> Option<Response> {
    handle_with_busy(agent, ports, request, &|| false)
}

/// Handle a pairing request while a caller can refuse a claim during a call.
///
/// The refusal happens only after the claim authenticates, before any key or
/// registration is changed - the same boundary the upstream agent uses.
pub fn handle_with_busy(
    agent: &Arc<Agent>,
    ports: &crate::control::Ports,
    request: &Request,
    call_active: &dyn Fn() -> bool,
) -> Option<Response> {
    match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/pair/v1/info") => Some(info(agent)),
        ("POST", "/pair/v1/claim") => Some(claim(agent, ports, request, call_active)),
        _ => None,
    }
}

/// What the phone needs to build a claim.
///
/// `server_time` is not decoration: the phone uses it to work out how far its
/// clock is from this host, because the two are rarely in sync and every later
/// request is timestamped.
fn info(agent: &Arc<Agent>) -> Response {
    match agent.with_pairing(|session| {
        (
            session.id.clone(),
            crate::config::base64_url_encode(&session.public_key),
            session.expires_at,
        )
    }) {
        Some((session_id, server_public_key, expires_at)) => {
            let server_time = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_millis() as u64)
                .unwrap_or_default();
            Response::ok(json!({
                "product": pairing::PRODUCT,
                "version": pairing::PROTOCOL_VERSION,
                "session_id": session_id,
                "server_public_key": server_public_key,
                "expires_at": expires_at,
                "server_time": server_time,
                "agent_id": agent.id(),
                // We keep the pairing receipt independent of the phone's legacy
                // per-device id; the client only sends `pairing_client_id` when
                // this capability is advertised.
            }))
        }
        // No window open, or the one that was open has expired. The phone reads
        // this as "nothing to pair with here", which is the honest answer.
        None => Response::error(
            404,
            "Not Found",
            "no_pairing_window",
            "没有打开的配对窗口，请在 Celmux 插件设置中开始配对",
        ),
    }
}

/// Exchange a sealed registration for a route proof.
fn claim(
    agent: &Arc<Agent>,
    ports: &crate::control::Ports,
    request: &Request,
    call_active: &dyn Fn() -> bool,
) -> Response {
    let payload: Value = match serde_json::from_slice(&request.body) {
        Ok(value) => value,
        Err(error) => {
            return Response::error(400, "Bad Request", "bad_request", &error.to_string());
        }
    };
    let session_id = payload
        .get("session_id")
        .and_then(Value::as_str)
        .unwrap_or("");
    let client_key_text = payload
        .get("client_public_key")
        .and_then(Value::as_str)
        .unwrap_or("");
    let sealed_text = payload
        .get("sealed_registration")
        .and_then(Value::as_str)
        .unwrap_or("");
    // `want_direct_route` is read but not acted on: a direct route is the only
    // kind this agent has, so there is nothing to choose between. Reading it
    // keeps a payload missing the field from being a parse error.
    let _want_direct_route = payload
        .get("want_direct_route")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if session_id.is_empty() || client_key_text.is_empty() || sealed_text.is_empty() {
        return Response::error(
            400,
            "Bad Request",
            "bad_request",
            "缺少 session_id、client_public_key 或 sealed_registration",
        );
    }
    let Some(client_key) = crate::config::base64_url_decode(client_key_text)
        .and_then(|bytes| <[u8; 32]>::try_from(bytes.as_slice()).ok())
    else {
        return Response::error(
            400,
            "Bad Request",
            "bad_request",
            "client_public_key 必须是 32 字节的 base64url",
        );
    };
    let Some(sealed) = crate::config::base64_url_decode(sealed_text) else {
        return Response::error(
            400,
            "Bad Request",
            "bad_request",
            "sealed_registration 不是有效的 base64url",
        );
    };
    let claim = Claim {
        session_id: session_id.to_owned(),
        client_public_key: client_key,
        sealed_registration: sealed,
    };
    // The window is consumed under its own lock: two claims must not both
    // succeed against one window, or a second phone could pair with a code that
    // was only ever shown once.
    let plaintext = agent.with_pairing(|session| {
        if session.id != claim.session_id {
            return Err("配对会话不匹配".to_owned());
        }
        session.open_claim(&claim.client_public_key, &claim.sealed_registration)
    });
    let Some(plaintext) = plaintext else {
        return Response::error(
            404,
            "Not Found",
            "no_pairing_window",
            "没有打开的配对窗口或已过期",
        );
    };
    let plaintext = match plaintext {
        Ok(plaintext) => plaintext,
        Err(error) => {
            return Response::error(403, "Forbidden", "invalid_code", &error);
        }
    };
    if call_active() {
        return Response::error(
            409,
            "Conflict",
            "call_in_progress",
            "正在通话，已保留原配对，请在通话结束后重新打开配对窗口",
        );
    }
    let registration = match pairing::parse_registration(&plaintext) {
        Ok(registration) => registration,
        Err(error) => {
            return Response::error(400, "Bad Request", "bad_registration", &error);
        }
    };
    let Some(encoded_secret) = registration.vowlan_secret.clone() else {
        return Response::error(
            400,
            "Bad Request",
            "missing_secret",
            "注册信息里没有 vowlan_secret，无法建立签名凭据",
        );
    };
    let Some(secret) = crate::config::base64_url_decode(&encoded_secret) else {
        return Response::error(
            400,
            "Bad Request",
            "bad_secret",
            "vowlan_secret 不是有效的 base64url",
        );
    };
    if secret.len() < 32 {
        return Response::error(
            400,
            "Bad Request",
            "bad_secret",
            "vowlan_secret 至少需要 32 字节",
        );
    }
    // Store the secret under the device that sent it, before answering: a proof
    // the phone accepts while the agent cannot verify its next request would
    // drop the very first call. Filed per device rather than replacing one slot,
    // so a second phone pairing does not cost the first one its key - that
    // earlier phone would simply stop being able to call or text, with no error
    // anywhere to explain it.
    //
    // A phone that sent no device id cannot be filed by one; its key goes under
    // the empty name, which still verifies. It gets no row in the list, because
    // there is nothing to name the row with.
    //
    // Written through the agent, which knows where it lives: a restart that
    // forgot the pairing would make the operator read six new digits every
    // time the plugin restarts, which is every config save and every upgrade.
    // A save that fails is a pairing that would not survive that restart, so it
    // is answered as a storage error instead of a success.
    if let Err(error) = agent.pair_device(registration.device_id.trim(), secret.clone()) {
        crate::log_warn!("celmux-plugin-airsim: 配对密钥未能保存，配对未生效: {error}");
        return Response::error(
            500,
            "Internal Server Error",
            "storage_error",
            &format!("无法保存配对: {error}"),
        );
    }
    agent.close_pairing();
    // Keep the phone in the list the settings page shows, and mark it the one
    // whose key this agent now verifies. Recorded before the response goes out
    // so the page's next poll already lists it.
    agent.record_pairing(&registration);
    // The phone's relay credential arrives once, here, and never again: it is
    // generated on the phone and registered with whatever relay the phone was
    // pointed at. Keeping it is what lets an external-relay installation sign its
    // events without the operator copying a secret by hand - and without this,
    // the external mode has nothing to authenticate with at all.
    if let Some(device_secret) = registration.device_secret.clone() {
        agent.set_relay_credentials(
            registration.device_id.clone(),
            device_secret,
            registration.relay_url.clone().unwrap_or_default(),
        );
        agent.persist_relay_credentials();
        crate::log_info!(
            "celmux-plugin-airsim: 已保存手机的 relay 凭据 device={} relay={}",
            if registration.device_id.is_empty() {
                "?"
            } else {
                &registration.device_id
            },
            registration.relay_url.as_deref().unwrap_or("本机")
        );
    }
    let proof = pairing::route_proof(
        &secret,
        session_id,
        client_key_text,
        &agent.id(),
        ports.control,
        ports.pcm,
    );
    let registration_proof = pairing::registration_proof(
        &secret,
        session_id,
        client_key_text,
        &agent.id(),
        &plaintext,
    );
    // A fingerprint, never the key: enough to tell "the phone signs with the key
    // it was given" from "the phone signs with something else", which is the
    // difference between a key-transport bug and a key-lookup bug.
    crate::log_info!(
        "celmux-plugin-airsim: agent {} 密钥指纹 {}",
        agent.id(),
        crate::config::base64_url_encode(&{
            use sha2::Digest as _;
            sha2::Sha256::digest(&secret)[..8].to_vec()
        })
    );
    crate::log_info!(
        "celmux-plugin-airsim: agent {} 配对成功 device={}",
        agent.id(),
        if registration.device_id.is_empty() {
            "?"
        } else {
            &registration.device_id
        }
    );
    Response::ok(json!({
        "configured": true,
        "agent_id": agent.id(),
        "device_name": agent.name(),
        "control_port": ports.control,
        "pcm_port": ports.pcm,
        "route_proof": proof,
        "registration_proof": registration_proof,
        "device_id_hint": short_hint(&registration.device_id),
    }))
}

/// The last few characters of a device id, which is all the phone shows.
fn short_hint(device_id: &str) -> String {
    if device_id.is_empty() {
        return String::new();
    }
    let visible: String = device_id
        .chars()
        .rev()
        .take(4)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    visible
}

#[cfg(test)]
mod tests {
    const TEST_PORTS: crate::control::Ports = crate::control::Ports {
        control: 8642,
        pcm: 8643,
    };

    use super::*;
    use crate::agents::AgentConfig;

    fn agent() -> Arc<Agent> {
        Arc::new(Agent::new(
            AgentConfig {
                lines: vec!["dji1".to_owned()],
                ..Default::default()
            },
            None,
        ))
    }

    fn request(method: &str, path: &str, body: &str) -> Request {
        Request {
            method: method.to_owned(),
            path: path.to_owned(),
            query: String::new(),
            headers: std::collections::HashMap::new(),
            body: body.as_bytes().to_vec(),
        }
    }

    /// With no window open there is nothing to pair against, and the answer says
    /// so instead of handing out a key nobody can use.
    #[test]
    fn info_without_a_window_reports_nothing_to_pair_with() {
        let response = handle(&agent(), &TEST_PORTS, &request("GET", "/pair/v1/info", "")).unwrap();
        assert_eq!(response.status, 404);
    }

    /// The info payload carries every field the client validates before it will
    /// build a claim.
    #[test]
    fn info_reports_the_product_version_and_key() {
        let agent = agent();
        agent
            .open_pairing(std::time::Duration::from_secs(300), "s1".to_owned())
            .unwrap();
        let response = handle(&agent, &TEST_PORTS, &request("GET", "/pair/v1/info", "")).unwrap();
        assert_eq!(response.status, 200);
        let body: Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(body["product"], "airsim-pair");
        assert_eq!(body["version"], 1);
        assert_eq!(body["session_id"], "s1");
        // The client rejects a key that is not 32 bytes.
        let key = crate::config::base64_url_decode(body["server_public_key"].as_str().unwrap());
        assert_eq!(key.map(|bytes| bytes.len()), Some(32));
        assert!(body["expires_at"].as_u64().unwrap() > 0);
        assert!(body["server_time"].as_u64().unwrap() > 0);
    }

    /// A claim against a closed window is refused rather than evaluated. The
    /// body is well formed on purpose: the point is that a valid-looking claim
    /// finds no window to be checked against.
    #[test]
    fn a_claim_without_a_window_is_refused() {
        let body = format!(
            r#"{{"session_id":"s1","client_public_key":"{}","sealed_registration":"{}"}}"#,
            crate::config::base64_url_encode(&[1_u8; 32]),
            crate::config::base64_url_encode(&[2_u8; 40])
        );
        let response = handle(
            &agent(),
            &TEST_PORTS,
            &request("POST", "/pair/v1/claim", &body),
        )
        .unwrap();
        assert_eq!(response.status, 404);
    }

    /// A malformed claim is a bad request, not a crash.
    #[test]
    fn a_malformed_claim_is_rejected() {
        let response = handle(
            &agent(),
            &TEST_PORTS,
            &request("POST", "/pair/v1/claim", "{}"),
        )
        .unwrap();
        assert_eq!(response.status, 400);
    }

    /// A well-formed claim with the wrong code must not pair: this is the only
    /// thing standing between a LAN eavesdropper and a signing secret.
    #[test]
    fn a_claim_that_does_not_decrypt_never_pairs() {
        let agent = agent();
        agent
            .open_pairing(std::time::Duration::from_secs(300), "s1".to_owned())
            .unwrap();
        let body = format!(
            r#"{{"session_id":"s1","client_public_key":"{}","sealed_registration":"{}"}}"#,
            crate::config::base64_url_encode(&[1_u8; 32]),
            crate::config::base64_url_encode(&[2_u8; 40])
        );
        let response = handle(
            &agent,
            &TEST_PORTS,
            &request("POST", "/pair/v1/claim", &body),
        )
        .unwrap();
        assert_eq!(response.status, 403);
        assert!(!agent.paired());
    }

    /// A session id that does not match the open window is refused before any
    /// decryption is attempted.
    #[test]
    fn a_claim_for_another_session_is_refused() {
        let agent = agent();
        agent
            .open_pairing(std::time::Duration::from_secs(300), "s1".to_owned())
            .unwrap();
        let body = format!(
            r#"{{"session_id":"other","client_public_key":"{}","sealed_registration":"{}"}}"#,
            crate::config::base64_url_encode(&[1_u8; 32]),
            crate::config::base64_url_encode(&[2_u8; 40])
        );
        let response = handle(
            &agent,
            &TEST_PORTS,
            &request("POST", "/pair/v1/claim", &body),
        )
        .unwrap();
        assert_eq!(response.status, 403);
    }

    #[test]
    fn a_non_pairing_path_is_left_to_the_caller() {
        assert!(handle(&agent(), &TEST_PORTS, &request("GET", "/v1/health", "")).is_none());
    }

    /// Pair one phone through the real claim route.
    ///
    /// A fresh window each time, because a window is consumed by the claim it
    /// answers - which is also what makes this the sequence an operator repeating
    /// "pair another phone" produces. Each phone gets its own key, the way a real
    /// app generates one per install.
    fn pair_phone(agent: &Arc<Agent>, device: &str, secret: &[u8]) {
        agent
            .open_pairing(std::time::Duration::from_secs(300), "s1".to_owned())
            .expect("配对窗口");
        let registration = format!(
            r#"{{"device_id":"{device}","vowlan_secret":"{}"}}"#,
            crate::config::base64_url_encode(secret)
        );
        let (sealed, client_key) = agent
            .with_pairing(|session| session.seal_for_test(registration.as_bytes()))
            .expect("窗口还在");
        let body = format!(
            r#"{{"session_id":"s1","client_public_key":"{}","sealed_registration":"{}"}}"#,
            crate::config::base64_url_encode(&client_key),
            crate::config::base64_url_encode(&sealed)
        );
        let response = handle(
            agent,
            &TEST_PORTS,
            &request("POST", "/pair/v1/claim", &body),
        )
        .expect("配对路由");
        assert_eq!(response.status, 200, "配对应当成功");
    }

    /// A claim that authenticates during a call is refused before any key or
    /// registration is written; the pairing window is left for after the call.
    #[test]
    fn a_claim_during_a_call_leaves_pairing_untouched() {
        let agent = agent();
        agent
            .open_pairing(std::time::Duration::from_secs(300), "s1".to_owned())
            .expect("配对窗口");
        let registration = r#"{"device_id":"phone-busy","vowlan_secret":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"#;
        let (sealed, client_key) = agent
            .with_pairing(|session| session.seal_for_test(registration.as_bytes()))
            .expect("窗口还在");
        let body = format!(
            r#"{{"session_id":"s1","client_public_key":"{}","sealed_registration":"{}"}}"#,
            crate::config::base64_url_encode(&client_key),
            crate::config::base64_url_encode(&sealed)
        );
        let response = handle_with_busy(
            &agent,
            &TEST_PORTS,
            &request("POST", "/pair/v1/claim", &body),
            &|| true,
        )
        .expect("配对路由");
        assert_eq!(response.status, 409);
        assert!(!agent.paired(), "通话中的 claim 不得写入密钥");
        assert!(
            agent.with_pairing(|_| ()).is_some(),
            "窗口应留给通话结束后的重试"
        );
    }

    /// Seventeen phones, seventeen working keys.
    ///
    /// There is no count limit: the map holds one key per phone, and refusing the
    /// seventeenth would take a handset off the operator for a reason nothing on
    /// screen explains. Nothing is evicted either - a pairing that silently
    /// dropped an older phone would break calls from it with no error anywhere.
    #[test]
    fn a_seventeenth_phone_pairs_and_nothing_is_evicted() {
        let agent = agent();
        let key = |index: u8| vec![index.wrapping_add(1); 32];
        for index in 0..17_u8 {
            pair_phone(&agent, &format!("phone-{index}"), &key(index));
        }
        let secrets = agent.secrets();
        assert_eq!(secrets.len(), 17, "17 个客户端都应当配对成功");
        for index in 0..17_u8 {
            assert_eq!(
                secrets.get(&format!("phone-{index}")),
                Some(&key(index)),
                "第 {index} 个客户端的密钥不得被挤掉"
            );
        }
        assert_eq!(agent.paired_clients().len(), 17, "列表里也应有 17 条");
        // The verifier is what actually accepts requests, so the oldest phone and
        // the newest must both still sign successfully - a key that is only
        // counted but no longer checked would look paired and refuse every call.
        let verifier = agent.verifier().expect("有密钥就有校验器");
        for index in [0_u8, 16] {
            let secret = key(index);
            let nonce = format!("nonce-{index}");
            let headers = signed_headers(&secret, &nonce);
            let matched = verifier
                .verify(
                    "GET",
                    "/v1/health",
                    b"",
                    &headers,
                    std::time::SystemTime::now(),
                )
                .expect("每个客户端的密钥都应被接受");
            assert_eq!(matched, format!("phone-{index}"), "签名者就是这台手机");
        }
    }

    /// Sign one request the way the phone does, so a key can be proven usable
    /// rather than merely present.
    fn signed_headers(secret: &[u8], nonce: &str) -> std::collections::HashMap<String, String> {
        use hmac::digest::KeyInit as _;
        use hmac::{Hmac, Mac};
        use sha2::{Digest, Sha256};
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs() as i64)
            .unwrap_or(0);
        let digest: String = Sha256::digest(b"")
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let canonical = format!("GET\n/v1/health\n{digest}\n{timestamp}\n{nonce}");
        let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC");
        mac.update(canonical.as_bytes());
        let mut headers = std::collections::HashMap::new();
        headers.insert(
            crate::auth::HEADER_SIGNATURE.to_owned(),
            crate::config::base64_url_encode(&mac.finalize().into_bytes()),
        );
        headers.insert(
            crate::auth::HEADER_TIMESTAMP.to_owned(),
            timestamp.to_string(),
        );
        headers.insert(crate::auth::HEADER_NONCE.to_owned(), nonce.to_owned());
        headers
    }

    /// A pairing that cannot be written down is refused, not reported as success.
    ///
    /// The key would otherwise live only in memory and be forgotten at the next
    /// restart - on every config save - leaving the phone that was told it paired
    /// with a gateway that does not know it.
    #[test]
    fn a_pairing_that_cannot_be_saved_is_a_storage_error() {
        let missing = std::env::temp_dir().join("celmux-airsim-no-such-directory");
        let _ = std::fs::remove_dir_all(&missing);
        let agent = Arc::new(
            Agent::new(
                AgentConfig {
                    lines: vec!["dji1".to_owned()],
                    ..Default::default()
                },
                None,
            )
            .with_store(&missing),
        );
        agent
            .open_pairing(std::time::Duration::from_secs(300), "s1".to_owned())
            .expect("配对窗口");
        let registration = format!(
            r#"{{"device_id":"phone-1","vowlan_secret":"{}"}}"#,
            crate::config::base64_url_encode(&[7_u8; 32])
        );
        let (sealed, client_key) = agent
            .with_pairing(|session| session.seal_for_test(registration.as_bytes()))
            .expect("窗口还在");
        let body = format!(
            r#"{{"session_id":"s1","client_public_key":"{}","sealed_registration":"{}"}}"#,
            crate::config::base64_url_encode(&client_key),
            crate::config::base64_url_encode(&sealed)
        );
        let response = handle(
            &agent,
            &TEST_PORTS,
            &request("POST", "/pair/v1/claim", &body),
        )
        .expect("配对路由");
        assert_eq!(response.status, 500, "写盘失败必须报错");
        let body: Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(body["code"], "storage_error");
        assert!(
            !agent.paired(),
            "写不下就不该只留在内存里，否则重启后凭空消失"
        );
    }

    /// The hint is only the tail of a device id, which is all the phone shows.
    #[test]
    fn the_device_hint_is_short() {
        assert_eq!(short_hint("ABCDEFGH1234"), "1234");
        assert_eq!(short_hint(""), "");
    }
}
