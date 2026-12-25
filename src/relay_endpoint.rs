// Copyright (c) 2026 anti-rainer
// SPDX-License-Identifier: MIT

//! The relay routes AirSIM's cloud path expects, served by this plugin.
//!
//! See [`crate::relay`] for why this process is the relay. This module is the
//! HTTP shape of it: five routes, each of which the phone calls with a body it
//! builds itself, and each of which answers with a document the phone decodes
//! strictly.
//!
//! Nothing here carries audio. A cloud call's media goes through the same PCM
//! gateway a direct call uses; the cloud path only decides how the phone reaches
//! the control plane. That is why the enqueue answer hands back a `media_url`
//! pointing at the PCM port - the phone then opens the same socket it would have
//! opened over the LAN.
//!
//! The routes are mounted on the settings listener, which is the one an operator
//! can put behind a reverse proxy: the phone requires `https`, and a proxy that
//! terminates TLS in front of this port is the smallest way to give it that.

use std::sync::Arc;

use serde_json::{Value, json};

use crate::agents::Fleet;
use crate::http::{Request, Response};
use crate::relay::{AgentReport, SERVICE, State, VERSION};

/// Which alert tokens already accepted each SMS delivery, and when.
type SmsDeliveryLog = std::sync::Mutex<
    std::collections::BTreeMap<String, (std::time::Instant, std::collections::BTreeSet<String>)>,
>;

/// What the relay needs to answer truthfully about the agent it fronts.
/// The settings a running process can adopt without being restarted.
#[derive(Clone, Default)]
pub struct LiveConfig {
    /// The id the phone binds its pairing to.
    pub agent_id: String,
    /// The PCM port a cloud call is handed; the same socket a direct call uses.
    pub pcm_port: u16,
    /// The line a command dials from when the phone does not name one.
    pub default_line: String,
    /// The push sender. Rebuilt when the APNs key or its identifiers change, so a
    /// key pasted into the settings page takes effect on the next push.
    pub pusher: Option<Arc<crate::apns::Pusher>>,
}

pub struct Context {
    pub state: Arc<State>,
    /// Celmux, for the line details the phone shows.
    pub client: Arc<crate::celmux::Client>,
    /// The values a settings change can replace while this process runs.
    ///
    /// Everything here used to be a plain field read straight off the config at
    /// startup, which made a settings page edit mean a restart. A restart drops
    /// the phone's registration and every open stream, so the values live behind a
    /// lock and the readers take a copy of the current one instead.
    pub live: Arc<std::sync::RwLock<LiveConfig>>,
    pub plugin_version: String,
    /// The agent half: where this plugin sends its events.
    ///
    /// Either this process's own relay or somebody else's, decided by
    /// `relay_target`. A single code path either way: the difference is only
    /// which side holds the APNs key.
    pub agent: Arc<crate::relay_agent::Agent>,
    /// Which alert tokens already accepted each SMS delivery.
    ///
    /// An APNs failure releases the token so a retry can still deliver; a
    /// successful delivery is remembered so a duplicate Celmux event does not
    /// ring the phone twice. This mirrors the relay's claim-before-send rule.
    pub sms_deliveries: Arc<SmsDeliveryLog>,
}

impl Context {
    fn claim_sms_token(&self, delivery_id: &str, token: &str) -> bool {
        let Ok(mut deliveries) = self.sms_deliveries.lock() else {
            return false;
        };
        let now = std::time::Instant::now();
        deliveries.retain(|_, (at, _)| {
            now.duration_since(*at) < std::time::Duration::from_secs(7 * 24 * 60 * 60)
        });
        let entry = deliveries
            .entry(delivery_id.to_owned())
            .or_insert_with(|| (now, std::collections::BTreeSet::new()));
        entry.0 = now;
        entry.1.insert(token.to_owned())
    }

    fn release_sms_token(&self, delivery_id: &str, token: &str) {
        if let Ok(mut deliveries) = self.sms_deliveries.lock()
            && let Some((_, tokens)) = deliveries.get_mut(delivery_id)
        {
            tokens.remove(token);
            if tokens.is_empty() {
                deliveries.remove(delivery_id);
            }
        }
    }

    /// The live settings, copied.
    fn live(&self) -> LiveConfig {
        self.live
            .read()
            .map(|live| live.clone())
            .unwrap_or_default()
    }

    fn agent_id(&self) -> String {
        self.live().agent_id
    }

    fn pcm_port(&self) -> u16 {
        self.live().pcm_port
    }

    fn default_line(&self) -> String {
        let configured = self.live().default_line;
        if !configured.is_empty() {
            return configured;
        }
        // A process that started before any line was assigned has no stored
        // default. Falling back to the first line Celmux reports keeps cloud
        // commands usable instead of dialing from an empty line label.
        self.client
            .lines()
            .ok()
            .and_then(|lines| lines.into_iter().next().map(|line| line.line_id))
            .unwrap_or_default()
    }

    /// The push sender, or a stub that says why it cannot push.
    fn pusher(&self) -> Arc<crate::apns::Pusher> {
        self.live()
            .pusher
            .unwrap_or_else(|| Arc::new(crate::apns::Pusher::new("", "", "", "", false)))
    }

    /// The address the phone should post call-control requests to.
    ///
    /// Upstream puts its own origin in the dial response so a phone pointed at one
    /// relay never sends a control request to another. An externally configured
    /// relay is that origin; a self-hosted one has no configured address to offer,
    /// so the field is left out rather than invented - the phone then keeps using
    /// the address it was given.
    fn public_relay_url(&self) -> String {
        if self.agent.target().is_own() {
            String::new()
        } else {
            self.agent.target().base()
        }
    }
}

/// Answer one relay route, or `None` if this path is not one of them.
pub fn handle(context: &Context, fleet: &Arc<Fleet>, request: &Request) -> Option<Response> {
    let path = request
        .path
        .split('?')
        .next()
        .unwrap_or(request.path.as_str());
    let path = path.trim_start_matches('/');
    let route = [
        "healthz",
        "v1/devices/register",
        "v1/devices/status",
        "v1/events/heartbeat",
        "v2/commands/enqueue",
        "v2/calls/",
        "v2/commands/result",
        "v1/events/call",
        "v2/commands/pull",
        "v2/commands/complete",
        "api/push/status",
        "api/push/mode",
        "api/push/register",
    ]
    .into_iter()
    // A route ending in `/` is a prefix: the call-action paths carry the call's
    // UUID, so they cannot be enumerated as literals.
    .find(|route| path == *route || (route.ends_with('/') && path.starts_with(route)))?;
    match (request.method.as_str(), route) {
        ("GET", "healthz") => Some(health()),
        ("POST", "v1/devices/register") => Some(register(context, request)),
        ("POST", "v1/devices/status") => Some(status(context, fleet, request)),
        ("POST", "v1/events/heartbeat") => Some(heartbeat_route(context, fleet, request)),
        ("POST", "v2/commands/enqueue") => Some(enqueue(context, fleet, request)),
        // Call control: `POST /v2/calls/{uuid}/actions` and
        // `GET /v2/calls/{uuid}/actions/{command_id}`. The phone answers, rejects
        // and hangs up through these, and without them a call cannot be ended from
        // the handset at all - it stayed ringing until the operator gave up.
        _ if path.starts_with("v2/calls/") => Some(call_control(context, fleet, path, request)),
        ("POST", "v2/commands/result") => Some(result(context, request)),
        // The agent-side routes, for when this process is its own relay. They
        // exist so the agent half has exactly one destination shape whether the
        // relay is local or remote.
        ("POST", "v1/events/call") => Some(receive_call(context, request)),
        ("POST", "v2/commands/pull") => Some(pull_commands()),
        ("POST", "v2/commands/complete") => Some(complete_command(request)),
        ("GET", "api/push/status") => Some(push_status(context)),
        ("POST", "api/push/mode") => Some(push_mode(context, request)),
        ("POST", "api/push/register") => Some(push_register(context, request)),
        _ => Some(Response::error(
            405,
            "Method Not Allowed",
            "method_not_allowed",
            "该 Relay 路由不支持此方法",
        )),
    }
}
/// `GET healthz`
///
/// The phone checks three things before it will talk to a relay at all: `ok`,
/// the service name, and that a version string is present. A relay that answers
/// anything else is treated as the wrong server rather than a broken one.
fn health() -> Response {
    Response::ok(json!({
        "ok": true,
        "service": SERVICE,
        "version": VERSION,
        // The routing capability the phone reads from the relay health document.
        // E2E SMS is deliberately not advertised: this relay cannot hold or use
        // an E2E key.
        "capabilities": {"agent_command_routing": 1},
    }))
}

/// `POST v1/devices/register`
///
/// The phone generates `device_id` and `device_secret` itself and registers them
/// here, so this stores credentials rather than issuing them. It answers
/// `{"registered": true}` and nothing else - the phone decodes exactly that.
fn register(context: &Context, request: &Request) -> Response {
    let body = match body_of(request) {
        Ok(body) => body,
        Err(response) => return response,
    };
    let (device, first) = context.state.register(&body);
    if device.device_id.is_empty() || device.device_secret.is_empty() {
        // Two ways to land here: an empty credential, or an identity that is not
        // the one this gateway is bound to. The second is the case that matters -
        // a stranger who reached the port tried to enrol - so it is a refusal
        // with an explicit reason rather than an empty-field complaint.
        return Response::error(
            403,
            "Forbidden",
            "registration_refused",
            "注册被拒绝：本网关已绑定其他设备，或凭据为空",
        );
    }
    // The push tokens and bundle are recorded but never used: this relay sends no
    // pushes, because a plugin has no APNs credentials. They are kept and reported
    // so an operator can see the phone did register for them, and so a future push
    // path does not need a second registration format.
    crate::log_info!(
        "celmux-plugin-airsim: Relay 设备已注册 device_id={} bundle={} env={} voip_token={} relay_url={} first={first} at={:?}",
        device.device_id,
        device.bundle_id,
        device.environment,
        if device.voip_token.is_empty() {
            "无"
        } else {
            "有"
        },
        device.relay_url,
        device.registered_at
    );
    Response::ok(json!({"registered": true}))
}

/// `GET api/push/status`
///
/// The phone reads this before it writes APNs credentials anywhere. Answering
/// `local_mode: true` means "this gateway keeps its pairing locally", and the
/// phone then skips the write - which is what this relay wants, since it sends no
/// pushes and has nowhere to put a token.
fn push_status(context: &Context) -> Response {
    let ready = context.pusher().status().ready();
    Response::ok(json!({
        // `local_mode` is what decides whether the phone hands its APNs token
        // over. It stays true until a key exists: a phone that gave up its token
        // to a gateway which cannot push would stop keeping its own connection
        // open and then never hear about a call at all.
        "local_mode": !ready,
        "cloud_enabled": true,
        "configured": true,
        // A call push needs a key that APNs will accept. Saying `true` without one
        // would make the phone stop keeping its own connection open and wait for
        // pushes that never come.
        "call_push_ready": ready,
        // Message notifications use the same APNs key over the bare bundle topic;
        // they are ready whenever the call push is.
        "message_push_ready": ready,
        "environment": if context.pusher().host().contains("sandbox") { "sandbox" } else { "production" },
        "relay_url": "",
        "last_error": context.pusher().status().reason().unwrap_or_default(),
    }))
}

/// `POST v1/events/call` — the agent side handing this relay a ringing call.
///
/// This is where the APNs key is used when this process is its own relay. The
/// event arrives authenticated as the phone, because the phone's record is what
/// carries the push token - the same rule an external relay applies, so the agent
/// half does not need to know which kind of relay it is talking to.
fn receive_call(context: &Context, request: &Request) -> Response {
    let body = match body_of(request) {
        Ok(body) => body,
        Err(response) => return response,
    };
    if !authenticated(context, &body) {
        return Response::error(401, "Unauthorized", "unauthorized", "device 凭据无效");
    }
    let text = |key: &str| {
        body.get(key)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned()
    };
    let expires_at = text("expires_at");
    let call = crate::relay::IncomingCall {
        call_id: text("call_id"),
        call_uuid: text("call_uuid"),
        call_secret: text("call_secret"),
        number: text("number"),
        caller_name: text("caller_name"),
        generation: body.get("generation").and_then(Value::as_u64).unwrap_or(1),
        issued_at: text("issued_at"),
        expires_at: expires_at.clone(),
        expires_unix: expires_seconds(&expires_at),
        media_url: text("media_url"),
    };
    if call.call_id.is_empty() || call.call_uuid.is_empty() {
        return Response::error(
            400,
            "Bad Request",
            "invalid_call",
            "call_id 与 call_uuid 不能为空",
        );
    }
    // The push itself. Everything above decided whether to send it; this is the
    // only place in the plugin that uses the APNs key, which is what makes the
    // key unnecessary when the relay is somebody else's.
    //
    // One agent can serve several phones and a ringing call has to reach all of
    // them: a phone that never got the push cannot ring, and the subscriber may
    // answer on any handset. Pushing only the first registration is what left
    // the second phone silent while the first rang.
    let tokens = context.state.voip_tokens();
    if tokens.is_empty() {
        return Response::error(409, "Conflict", "no_token", "手机尚未注册推送 token");
    }
    let mut payload = json!({
        "aps": {"content-available": 1},
        "event": "incoming_call",
        "agent_id": context.agent_id(),
        "call_id": call.call_id,
        "call_uuid": call.call_uuid,
        "generation": call.generation,
        "number": call.number,
        "caller_name": call.caller_name,
        "issued_at": call.issued_at,
        "expires_at": call.expires_at,
        "call_secret": call.call_secret,
        "media_transport": "legacy_pcm",
    });
    if !call.media_url.is_empty() {
        payload["media_url"] = json!(call.media_url);
    }
    // Every phone gets the same payload and the same collapse id, so the call
    // looks like one call to each of them rather than a fresh one per push.
    let mut accepted = 0_usize;
    let mut failures = Vec::new();
    for token in &tokens {
        let outcome =
            context
                .pusher()
                .push_voip(token, &payload, &call.call_uuid, call.expires_unix);
        if outcome.status.is_some_and(crate::apns::Outcome::accepted) {
            accepted += 1;
        } else {
            failures.push(outcome.describe());
        }
    }
    if accepted == 0 {
        crate::log_warn!(
            "celmux-plugin-airsim: APNs 推送未受理 call_id={} 全部 {} 台设备失败: {}",
            call.call_id,
            tokens.len(),
            failures.join("; ")
        );
        return Response::error(502, "Bad Gateway", "push_failed", &failures.join("; "));
    }
    // A partial delivery is still a ringing call: reporting failure would make
    // the caller believe nobody was reached while some handset is ringing.
    if !failures.is_empty() {
        crate::log_warn!(
            "celmux-plugin-airsim: APNs 部分推送失败 call_id={} 已受理 {}/{} {}",
            call.call_id,
            accepted,
            tokens.len(),
            failures.join("; ")
        );
    }
    Response::ok(json!({
        "accepted": true,
        "call_id": call.call_id,
        "devices": tokens.len(),
        "delivered": accepted,
    }))
}

/// Run one command a relay handed us, and report how it ended.
///
/// The relay is a queue, not an actor: it holds what the phone enqueued and waits
/// for this side to say what happened. Reporting the outcome is not optional -
/// a relay that never hears back keeps the command open, and the phone polls it
/// until it times out.
fn dispatch_pulled(context: &Arc<Context>, command: &Value) {
    let text = |key: &str| {
        command
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned()
    };
    let command_id = text("command_id");
    let kind = text("type");
    let number = text("number");
    let message = text("message");
    // The phone names the card in `sim_account`; only when it omits it does the
    // gateway fall back to its own default line.
    let requested_line = text("sim_account").replace("%23", "#");
    let line = if requested_line.trim().is_empty() {
        context.default_line()
    } else {
        requested_line
    };
    let outcome = match kind.as_str() {
        "dial" => context.client.dial(&line, &number).map(|_| ()),
        "hangup" => context
            .client
            .call_action("hangup", &text("call_id"))
            .map(|_| ()),
        "answer" => context
            .client
            .call_action("answer", &text("call_id"))
            .map(|_| ()),
        // The app enqueues a DTMF key as `type: "dtmf", number: digit`, one key
        // per command, because that is what a keypress produces. Celmux accepts
        // the whole sequence at once, so this is forwarded as a one-key sequence.
        // An empty `number` is an error rather than a silent no-op: the caller
        // is waiting on this command's result, and reporting success for a key
        // that was never played would show the operator a keypress that did not
        // reach the network.
        "dtmf" => {
            let digit = text("number");
            if digit.is_empty() {
                Err(crate::celmux::Error::Transport(
                    "DTMF 命令缺少 number 字段".to_owned(),
                ))
            } else {
                context
                    .client
                    .call_action_with_digits("dtmf", &text("call_id"), &digit)
                    .map(|_| ())
            }
        }
        // Upstream's name for it: the phone sends `send_sms`.
        "send_sms" | "sms" => context
            .client
            .send_sms(&line, &number, &message)
            .map(|_| ()),
        other => Err(crate::celmux::Error::Transport(format!(
            "不支持的命令类型: {other}"
        ))),
    };
    match outcome {
        Ok(()) => {
            crate::log_info!("celmux-plugin-airsim: 云端命令执行完成 {kind} {command_id}");
            let _ = context.agent.complete(&command_id, true, "");
        }
        Err(error) => {
            crate::log_warn!("celmux-plugin-airsim: 云端命令执行失败 {kind} {command_id}: {error}");
            let _ = context
                .agent
                .complete(&command_id, false, &error.to_string());
        }
    }
}

/// What the agent side signs an event with.
///
/// Three sources, in order of authority:
///
/// * the phone's own relay credential, captured at pairing - the only one that
///   can be right when the relay is somebody else's, because the phone generated
///   it and registered it there;
/// * the registered device, when this process is the relay and registered the
///   phone itself;
/// * an explicitly configured pair, for a phone paired before the claim's
///   credential was kept.
fn signing_credentials(context: &Arc<Context>) -> Option<crate::relay_agent::Credentials> {
    if let Some(relay) = context.state.phone_relay() {
        return Some(crate::relay_agent::Credentials {
            device_id: relay.device_id,
            device_secret: relay.device_secret,
        });
    }
    context.state.credentials().map(
        |(device_id, device_secret)| crate::relay_agent::Credentials {
            device_id,
            device_secret,
        },
    )
}

/// Deliver a received message to the phone, from this process's own relay.
///
/// The APNs side of an SMS event, kept next to the call path so both use the one
/// key. Only reached when this plugin is its own relay: an external relay does
/// this with its own key, and posting the event to ourselves over loopback would
/// be the plaintext path that does not exist here.
pub fn deliver_sms_locally(context: &Arc<Context>, event: &crate::relay_agent::SmsEvent) {
    // Every phone that can show a message gets it. A message is not addressed to
    // one handset: the subscriber reads it on whichever phone is in hand, and a
    // push to only the first registration left the others showing nothing until
    // their next poll.
    let tokens = context.state.alert_tokens();
    if tokens.is_empty() {
        // Without an alert token there is no push channel for a message. The
        // phone still gets it on its next poll, so this is not an error.
        return;
    }
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as i64)
        .unwrap_or(0);
    // A receipt far in the future is not a receipt; fall back to the carrier
    // timestamp, exactly like the upstream relay does.
    let receipt = event
        .received_at_ms
        .and_then(|value| i64::try_from(value).ok())
        .filter(|value| *value > 0 && *value <= now_ms + 300_000);
    let effective = receipt.or_else(|| crate::control_api::parse_timestamp_ms(&event.timestamp));
    let history = effective.is_some_and(|value| value < now_ms - 15 * 60 * 1000);
    let mut payload = json!({
        "event": "incoming_sms",
        // Which agent this message belongs to. The phone keeps several devices in
        // its history; without this a push is applied to whichever device is
        // selected, so a message from the second gateway lands in the first one's
        // conversation.
        "agent_id": context.agent_id(),
        "sender": event.sender,
        "content": event.content,
        "code": event.code,
        "delivery_id": event.delivery_id,
        "timestamp": event.timestamp,
        // The card it arrived on. APNs is not the authoritative copy - the agent's
        // own list is - but a push that omits the line is what made the client
        // erase a label it already knew.
        "sim_slot": event.sim_slot,
        "content_truncated": false,
    });
    if let Some(receipt) = receipt {
        payload["received_at_ms"] = json!(receipt);
    }
    if history {
        payload["aps"] = json!({"content-available": 1});
    } else {
        payload["aps"] = json!({
            "alert": {"title": event.sender, "body": event.content},
            "sound": "default",
            "thread-id": format!("airsim-sms-{}", event.sender)
                .chars()
                .take(64)
                .collect::<String>(),
            "content-available": 1,
            "mutable-content": 1,
        });
    }
    // An alert push is addressed to the bare bundle id, not `<bundle>.voip`: it is
    // an ordinary notification, and the wrong topic is answered `TopicDisallowed`.
    let mut delivered = 0_usize;
    for token in &tokens {
        if !context.claim_sms_token(&event.delivery_id, token) {
            continue;
        }
        let collapse_id = format!("{}:{}", context.agent_id(), event.delivery_id);
        let outcome = context
            .pusher()
            .push_sms(token, &payload, &collapse_id, history);
        if outcome.status.is_some_and(crate::apns::Outcome::accepted) {
            delivered += 1;
        } else {
            context.release_sms_token(&event.delivery_id, token);
        }
    }
    crate::log_info!(
        "celmux-plugin-airsim: 短信推送 delivery_id={} 通道={} 已受理 {}/{}",
        event.delivery_id,
        if history { "background" } else { "alert" },
        delivered,
        tokens.len()
    );
}

/// `POST /v2/calls/{uuid}/actions` and its result route.
///
/// How the phone answers, rejects and hangs up. Without these a call placed through
/// the cloud path could not be ended from the handset: the phone had no route to
/// ask for it, so it rang until the operator gave up, and the next dial was refused
/// because the line was still busy.
fn call_control(context: &Context, fleet: &Arc<Fleet>, path: &str, request: &Request) -> Response {
    let rest = match path.strip_prefix("v2/calls/") {
        Some(rest) => rest,
        None => return Response::error(404, "Not Found", "not_found", "Relay 路由不存在"),
    };
    let mut segments = rest.split('/');
    let call_uuid = segments.next().unwrap_or("");
    let (second, third) = (segments.next(), segments.next());
    // Only `actions` and `actions/{command_id}` exist under this prefix.
    if second != Some("actions") {
        return Response::error(404, "Not Found", "not_found", "Relay 路由不存在");
    }
    // The UUID is in the path, so a malformed one cannot address a call.
    if !is_uuid(call_uuid) {
        return Response::error(400, "Bad Request", "invalid_call_uuid", "call UUID 无效");
    }

    if request.method == "GET" {
        // The phone polls this for the outcome. This agent runs the action inline, so
        // by the time it asks the answer is already known.
        let _ = third;
        return Response::ok(json!({
            "status": "done",
            "call_uuid": call_uuid,
        }));
    }

    let body = match body_of(request) {
        Ok(body) => body,
        Err(response) => return response,
    };
    if !authenticated(context, &body) {
        return Response::error(401, "Unauthorized", "unauthorized", "device 凭据无效");
    }
    let device_id = body.get("device_id").and_then(Value::as_str).unwrap_or("");
    let paired = fleet
        .list()
        .iter()
        .any(|agent| agent.is_paired_device(device_id));
    if !paired {
        return Response::error(
            403,
            "Forbidden",
            "not_paired",
            "该设备未与本网关配对，不能控制通话",
        );
    }
    // Upstream's vocabulary, not SIP's: the phone sends these three.
    let action = body.get("action").and_then(Value::as_str).unwrap_or("");
    let command_id = body.get("command_id").and_then(Value::as_str).unwrap_or("");
    // Celmux numbers its calls itself and knows nothing of `outgoing-<uuid>`, so the
    // id the phone echoes back has to be resolved against the live call. Sending it
    // through was answered `call_id 无效`, which is why hanging up never worked.
    let requested = body.get("call_id").and_then(Value::as_str).unwrap_or("");
    let call_id = context
        .client
        .calls()
        .ok()
        .and_then(|value| live_call_id(&value, call_uuid))
        .or_else(|| Some(requested.to_owned()).filter(|id| !id.is_empty()))
        .unwrap_or_default();
    if call_id.is_empty() {
        return Response::error(404, "Not Found", "call_not_found", "没有正在进行的通话");
    }
    let verb = match action {
        "answer" => "answer",
        // A rejected incoming call and an ended one are the same act on the line.
        "reject" | "end" | "hangup" => "hangup",
        other => {
            return Response::error(
                400,
                "Bad Request",
                "invalid_action",
                &format!("不支持的通话动作: {other}"),
            );
        }
    };
    match context.client.call_action(verb, &call_id) {
        Ok(_) => {
            crate::log_info!(
                "celmux-plugin-airsim: 通话动作 {action} call_uuid={call_uuid} call_id={call_id} command_id={command_id}"
            );
            Response::ok(json!({
                "status": "accepted",
                "action": action,
                "call_id": call_id,
                "call_uuid": call_uuid,
                "command_id": command_id,
            }))
        }
        Err(error) => {
            crate::log_warn!("celmux-plugin-airsim: 通话动作失败 {action}: {error}");
            Response::error(502, "Bad Gateway", "call_action_failed", &error.to_string())
        }
    }
}

/// The id Celmux uses for the call the phone is acting on.
///
/// One call at a time per line, so the live entry is the answer; the phone's own id
/// is only a hint for choosing between several.
fn live_call_id(calls: &Value, call_uuid: &str) -> Option<String> {
    let rows = calls.as_array()?;
    let active = rows.iter().find(|call| {
        matches!(
            call.get("state").and_then(Value::as_str),
            Some("active") | Some("dialing") | Some("ringing") | Some("early")
        )
    })?;
    let _ = call_uuid;
    let id = active.get("id")?;
    Some(match id {
        Value::Number(number) => number.to_string(),
        Value::String(text) => text.clone(),
        _ => return None,
    })
}

/// Whether `value` is a hyphenated UUID, which is what the phone round-trips
/// through `UUID(uuidString:)`.
fn is_uuid(value: &str) -> bool {
    let groups: Vec<&str> = value.split('-').collect();
    groups.len() == 5
        && [8, 4, 4, 4, 12]
            .iter()
            .zip(groups.iter())
            .all(|(length, group)| {
                group.len() == *length && group.chars().all(|c| c.is_ascii_hexdigit())
            })
}

/// `POST v2/commands/pull` — what the phone queued for this agent.
///
/// Nothing is queued here: this plugin's commands arrive over its own control
/// port from the phone directly, not through the relay's queue. Answering an
/// empty list rather than 404 keeps the agent half's loop uniform.
fn pull_commands() -> Response {
    Response::ok(json!({"commands": []}))
}

/// `POST v2/commands/complete` — how a pulled command ended.
fn complete_command(request: &Request) -> Response {
    match body_of(request) {
        Ok(body) => {
            let command_id = body.get("command_id").and_then(Value::as_str).unwrap_or("");
            Response::ok(json!({"ok": true, "command_id": command_id}))
        }
        Err(response) => response,
    }
}

/// `expires_at` as seconds since the epoch, for `apns-expiration`.
fn expires_seconds(text: &str) -> u64 {
    chrono::DateTime::parse_from_rfc3339(text)
        .map(|at| at.timestamp().max(0) as u64)
        // No usable expiry means the push is not stored at all, which is the safe
        // reading: a call that has already ended must not ring late.
        .unwrap_or(0)
}

/// `POST api/push/mode`
///
/// Enabling or disabling the cloud path. The mode is the operator's choice at the
/// phone, so this records nothing and confirms: the phone drives every cloud
/// request itself, and this relay has no schedule of its own to start.
fn push_mode(context: &Context, request: &Request) -> Response {
    let body = match body_of(request) {
        Ok(body) => body,
        Err(response) => return response,
    };
    let enabled = body.get("enabled").and_then(Value::as_bool).unwrap_or(true);
    crate::log_info!(
        "celmux-plugin-airsim: Relay 云端模式 {}",
        if enabled { "开启" } else { "关闭" }
    );
    if enabled {
        // A heartbeat right away, so the directory the phone is about to read
        // already has this agent online instead of waiting a full interval.
        context.state.heartbeat(&json!({}));
    }
    Response::ok(json!({"ok": true, "enabled": enabled}))
}

/// `POST api/push/register`
///
/// APNs token registration. This relay sends no pushes - a plugin has no APNs
/// credentials - so nothing is stored and the answer says so. Reporting success
/// would make the phone wait for pushes that never arrive.
fn push_register(context: &Context, request: &Request) -> Response {
    let body = match body_of(request) {
        Ok(body) => body,
        Err(response) => return response,
    };
    // A registration carries the same device credentials every other route uses,
    // so it is authenticated the same way rather than accepted anonymously.
    if body.get("device_id").is_some() && !authenticated(context, &body) {
        return Response::error(401, "Unauthorized", "unauthorized", "device 凭据无效");
    }
    // The token is kept whatever the key situation: an operator who adds a p8
    // tomorrow should not have to make the phone register again.
    let stored = context.state.store_push_tokens(&body);
    let ready = context.pusher().status().ready();
    Response::ok(json!({
        "registered": stored && ready,
        "local_mode": !ready,
        "reason": context.pusher().status().reason().unwrap_or_default(),
    }))
}

/// Tell one phone that a call is coming in.
///
/// The payload is read field by field out of `payload.dictionaryPayload` by the
/// app, so these names are the contract, not a preference: `event` must be
/// `incoming_call`, `call_uuid` must parse as a UUID, and `expires_at` is compared
/// against the phone's clock - an expired push is dropped silently, which is what
/// keeps a late push from ringing a phone after the caller gave up.
pub fn push_incoming_call(
    context: &Arc<Context>,
    call: &crate::relay::IncomingCall,
) -> crate::apns::Outcome {
    // A self-hosted relay already knows the phone it registered, so the agent can
    // sign as it without being configured. An explicitly configured pair is not
    // overwritten: an external relay needs the registration it holds itself.
    if let Some(credentials) = signing_credentials(context) {
        context.agent.adopt(credentials);
    }
    // Own relay: the push happens here, with this process's key, without an event
    // becoming a socket. This is why no plaintext HTTP path exists.
    if context.agent.target().is_own() {
        // `receive_call` authenticates this body against the device registered
        // with this relay's own State, not against whatever credential the phone
        // may have reported for some other relay at pairing time.
        let (device_id, device_secret) = context.state.credentials().unwrap_or_else(|| {
            let credentials = context.agent.credentials();
            (credentials.device_id, credentials.device_secret)
        });
        let body = json!({
            "device_id": device_id,
            "device_secret": device_secret,
            "call_id": call.call_id,
            "call_uuid": call.call_uuid,
            "call_secret": call.call_secret,
            "number": call.number,
            "caller_name": call.caller_name,
            "generation": call.generation,
            "issued_at": call.issued_at,
            "expires_at": call.expires_at,
            "media_url": call.media_url,
        });
        let request = Request {
            method: "POST".to_owned(),
            path: "/v1/events/call".to_owned(),
            query: String::new(),
            headers: std::collections::HashMap::new(),
            body: serde_json::to_vec(&body).unwrap_or_default(),
        };
        let response = receive_call(context, &request);
        let accepted = response.status == 200;
        crate::log_info!(
            "celmux-plugin-airsim: 来电事件本地派发 call_id={} status={}",
            call.call_id,
            response.status
        );
        return crate::apns::Outcome {
            status: Some(if accepted { 200 } else { response.status }),
            reason: if accepted {
                String::new()
            } else {
                String::from_utf8_lossy(&response.body).into_owned()
            },
            apns_id: String::new(),
        };
    }
    // Somebody else's relay: the event travels there over HTTPS and their key
    // does the push. This installation needs no APNs key in that case.
    if let Err(error) = context.agent.call(call) {
        crate::log_warn!(
            "celmux-plugin-airsim: 来电事件发送失败 call_id={}: {error}",
            call.call_id
        );
        return crate::apns::Outcome {
            status: None,
            reason: error,
            apns_id: String::new(),
        };
    }
    crate::log_info!(
        "celmux-plugin-airsim: 来电事件已送往外接 relay call_id={} relay={}",
        call.call_id,
        context.agent.target().base()
    );
    crate::apns::Outcome {
        status: Some(202),
        reason: String::new(),
        apns_id: String::new(),
    }
}

/// The heartbeat an agent reports, with the fields a relay's directory keeps.
///
/// `self_report()` only knows the fixed facts about the gateway; the agent's id,
/// name, number and card list come from the live report. An external relay uses
/// these to fill its directory, and omitting them left this agent named
/// "legacy" with no number or slots there.
fn heartbeat_report(context: &Arc<Context>, fleet: &Arc<Fleet>) -> Value {
    let mut beat = crate::relay::self_report();
    let info = report(context, fleet);
    if let Some(object) = beat.as_object_mut() {
        object.insert("agent_id".to_owned(), json!(info.id));
        object.insert("device_name".to_owned(), json!(info.name));
        object.insert("manufacturer".to_owned(), json!("Celmux"));
        object.insert("model".to_owned(), json!("Celmux VoWiFi Gateway"));
        object.insert("phone_number".to_owned(), json!(info.number));
        object.insert("sim_slots".to_owned(), json!(info.sim_slots));
    }
    beat
}

/// `POST v1/events/heartbeat`
///
/// The upstream agent sends this every 120 s and the phone counts an agent online
/// for 150 s after the last one, which is why this route exists at all: without it
/// every other route answers correctly and the self-test still fails on "Agent
/// 心跳".
/// Keep this agent's own heartbeat fresh.
///
/// This process is both the agent and the relay, so no outside party would ever
/// report in on its behalf. Without this timer the directory answers every request
/// correctly and still says "心跳过期", because the last heartbeat was whenever the
/// phone last happened to touch it - and the phone's self-test reads exactly that.
pub fn spawn_heartbeat(context: Arc<Context>, fleet: Arc<Fleet>) {
    // The command poller runs on its own thread: a pull that blocks for a relay's
    // timeout must not delay the heartbeat, which is what the phone reads to
    // decide whether this gateway is alive.
    if !context.agent.target().is_own() {
        let polling = Arc::clone(&context);
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(std::time::Duration::from_secs(5));
                if let Some(credentials) = signing_credentials(&polling) {
                    polling.agent.adopt(credentials);
                }
                if !polling.agent.ready() {
                    continue;
                }
                match polling.agent.pull() {
                    Ok(reply) if reply.accepted() => {
                        let commands = reply
                            .body
                            .get("commands")
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default();
                        for command in commands {
                            dispatch_pulled(&polling, &command);
                        }
                    }
                    Ok(reply) => crate::log_warn!(
                        "celmux-plugin-airsim: relay 拒绝命令拉取: HTTP {}",
                        reply.status
                    ),
                    // A relay that is temporarily unreachable is not an error worth
                    // a line every five seconds.
                    Err(_) => {}
                }
            }
        });
    }
    std::thread::spawn(move || {
        loop {
            let report = heartbeat_report(&context, &fleet);
            // The same check a relay applies. Failing here would mean this side is
            // about to have every heartbeat rejected, which is worth knowing from
            // its own log rather than from the relay's.
            let state = report
                .get("cellular_state")
                .and_then(Value::as_str)
                .unwrap_or("");
            if !crate::relay::valid_cellular_state(state) {
                crate::log_warn!(
                    "celmux-plugin-airsim: 心跳 cellular_state 不合法（{state}），relay 会拒绝"
                );
            }
            // Local state first: the directory this process serves must be right
            // even when the configured relay is far away or down.
            context.state.heartbeat(&report);
            // Then the relay, when it is somebody else's. Our own was recorded by
            // the line above: there is nothing to send and no socket to open.
            if !context.agent.target().is_own() {
                if let Some(credentials) = signing_credentials(&context) {
                    context.agent.adopt(credentials);
                }
                match context.agent.heartbeat(&report) {
                    Ok(reply) if reply.accepted() => {}
                    Ok(reply) => crate::log_warn!(
                        "celmux-plugin-airsim: 外部 relay 拒绝心跳: HTTP {}",
                        reply.status
                    ),
                    Err(error) => {
                        crate::log_warn!("celmux-plugin-airsim: 心跳发送失败: {error}")
                    }
                }
            }
            std::thread::sleep(crate::relay::HEARTBEAT_INTERVAL);
        }
    });
}

fn heartbeat_route(context: &Context, fleet: &Arc<Fleet>, request: &Request) -> Response {
    let body = match body_of(request) {
        Ok(body) => body,
        Err(response) => return response,
    };
    if !authenticated(context, &body) {
        return Response::error(401, "Unauthorized", "unauthorized", "device 凭据无效");
    }
    // Only the paired phone reports for this gateway. A stranger's heartbeat would
    // move the operator's agent in and out of the window the phone reads, which is
    // the one thing this route is trusted for.
    let device_id = body.get("device_id").and_then(Value::as_str).unwrap_or("");
    let paired = fleet
        .list()
        .iter()
        .any(|agent| agent.is_paired_device(device_id));
    if !paired {
        return Response::error(
            403,
            "Forbidden",
            "not_paired",
            "该设备未与本网关配对，不能上报心跳",
        );
    }
    context.state.heartbeat(&body);
    Response::ok(json!({"ok": true}))
}

/// `POST v1/devices/status`
///
/// The directory the phone's self-test reads, and the only place it learns
/// whether this agent is online. Online means a heartbeat inside the window the
/// phone counts, not merely that the process is up: reporting this plugin online
/// without a heartbeat would make the phone's check meaningless.
fn status(context: &Context, fleet: &Arc<Fleet>, request: &Request) -> Response {
    let body = match body_of(request) {
        Ok(body) => body,
        Err(response) => return response,
    };
    // The directory names the operator's number and carrier. Only the paired phone
    // has any business reading it: a device that merely registered is a stranger,
    // and this route used to hand it the number anyway.
    let device_id = body.get("device_id").and_then(Value::as_str).unwrap_or("");
    let paired = fleet
        .list()
        .iter()
        .any(|agent| agent.is_paired_device(device_id));
    if !paired {
        if !authenticated(context, &body) {
            return Response::error(401, "Unauthorized", "unauthorized", "device 凭据无效");
        }
        // A registered device gets a truthful, empty answer rather than a refusal:
        // the phone's own self-test asks this route, and telling it "no such route"
        // would read as a relay fault.
        return Response::ok(json!({
            "ok": true,
            "cloud_online": false,
            "agents": [],
            "at_ok": false,
        }));
    }
    if !authenticated(context, &body) {
        return Response::error(401, "Unauthorized", "unauthorized", "device 凭据无效");
    }
    Response::ok(context.state.status(&report(context, fleet)))
}

/// The UUID a call is known by.
///
/// Derived from the command id so a retried enqueue names the same call instead of
/// minting a second identity the phone would treat as a different call.
fn call_uuid_for(command_id: &str) -> String {
    crate::control::uuid_v5_like(command_id)
}

/// `POST v2/commands/enqueue`
///
/// The phone asks this agent to dial, send, or act on a call. The answer has to
/// carry the call identity the phone will use for media, and it is decoded
/// strictly: a missing `call` or `media_url` makes the phone treat the command as
/// unsupported and never place the call.
///
/// `media_url` points at the PCM port, so the phone opens the same audio socket
/// it would have opened over the LAN - the cloud path differs only in which
/// address the control plane is reached at.
fn enqueue(context: &Context, fleet: &Arc<Fleet>, request: &Request) -> Response {
    let body = match body_of(request) {
        Ok(body) => body,
        Err(response) => return response,
    };
    if !authenticated(context, &body) {
        return Response::error(401, "Unauthorized", "unauthorized", "device 凭据无效");
    }
    // Registering proves only that the caller knows the secret it invented. Acting
    // on the operator's SIM is reserved for the phone that paired: otherwise any
    // stranger who registers can dial out and send messages on these lines.
    let device_id = body.get("device_id").and_then(Value::as_str).unwrap_or("");
    let paired = fleet
        .list()
        .iter()
        .any(|agent| agent.is_paired_device(device_id));
    if !paired {
        crate::log_warn!(
            "celmux-plugin-airsim: Relay 拒绝命令：device_id={device_id} 不是已配对的手机"
        );
        return Response::error(
            403,
            "Forbidden",
            "not_paired",
            "该设备未与本网关配对，不能控制线路",
        );
    }
    let command = context.state.enqueue(&body);
    if command.command_id.is_empty() {
        return Response::error(400, "Bad Request", "bad_command", "command_id 不能为空");
    }
    let agent = report(context, fleet);
    crate::log_info!(
        "celmux-plugin-airsim: Relay 命令 {} command_id={} number={}",
        command.kind,
        command.command_id,
        command.number
    );
    // The call identity is derived from the command so a retried enqueue for the
    // same command names the same call, which is what the phone's dial receipt
    // expects.
    // The command runs here rather than being handed back to the phone: the phone
    // enqueued it precisely so this agent would act. It is dispatched after the
    // answer is composed, because a dial can take a second and the phone's
    // enqueue timeout is short.
    let dispatch = Dispatch {
        state: Arc::clone(&context.state),
        client: Arc::clone(&context.client),
        command: command.clone(),
        line: context.default_line().clone(),
        agent_id: context.agent_id().clone(),
    };
    std::thread::spawn(move || dispatch.run());
    let call_id = format!("outgoing-{}", command.command_id);
    // The call identity the phone will use for every later control request. It has
    // to be a real UUID: the phone's control client does
    // `UUID(uuidString: envelope.callUUID)` and silently drops the call when that
    // fails, which is the "missing call_uuid" the operator sees.
    let call_uuid = call_uuid_for(&command.command_id);
    Response::ok(json!({
        "accepted": true,
        "command_id": command.command_id,
        "status": "accepted",
        // The phone will not place the call unless the agent it enqueued on is
        // the one answering, so this is the gateway's own liveness.
        "agent_connected": true,
        "call": {
            "agent_id": agent.id,
            "call_id": call_id.clone(),
            "call_uuid": call_uuid.clone(),
            "generation": 1,
            "direction": "outgoing",
            // Where the phone sends `POST /v2/calls/{uuid}/actions`. Upstream
            // carries its own origin here so a phone pointed at one relay never
            // posts a control request to another.
            "relay_url": context.public_relay_url(),
            // The phone signs its media handshake with this; the PCM gateway
            // already authenticates with the pairing secret, so it is the same
            // credential the direct path uses rather than a second one.
            "call_secret": "",
            "media_url": format!("tcp://{}:{}", agent.name, context.pcm_port()),
            "media_transport": "legacy_pcm",
        },
    }))
}

/// `POST v2/commands/result`
///
/// How a command ended. The phone polls this after enqueuing; `completed` and
/// `failed` are the two states it stops on.
fn result(context: &Context, request: &Request) -> Response {
    let body = match body_of(request) {
        Ok(body) => body,
        Err(response) => return response,
    };
    if !authenticated(context, &body) {
        return Response::error(401, "Unauthorized", "unauthorized", "device 凭据无效");
    }
    let command_id = body
        .get("command_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_owned();
    let Some(command) = context.state.command(&command_id) else {
        return Response::ok(json!({
            "command_id": command_id,
            "status": "failed",
            "error": "未知命令",
        }));
    };
    Response::ok(json!({
        "command_id": command.command_id,
        "status": command.status,
        "result": if command.status == "completed" {
            // Upstream agents put which effect happened in `result`; the phone
            // requires `dialing: true` for a dial and `sent: true` for both SMS
            // and DTMF (DTMF has nothing else to report).
            match command.kind.as_str() {
                "dial" => json!({
                    "dialing": true,
                    "number": command.number,
                    "android_confirmed": true,
                }),
                "send_sms" => json!({"sent": true, "segments": 1}),
                "dtmf" => json!({"sent": true}),
                "answer" => json!({"answered": true}),
                "reject" => json!({"rejected": true}),
                "hangup" | "end" => json!({"hung_up": true}),
                _ => json!({}),
            }
        } else {
            Value::Null
        },
        "error": if command.error.is_empty() { Value::Null } else { json!(command.error) },
    }))
}

/// One enqueued command, on its way to Celmux.
///
/// It runs on its own thread: the phone waits a short time for the enqueue answer
/// and a dial takes longer than that, so the answer goes out first and the outcome
/// is left for the phone to poll.
struct Dispatch {
    state: Arc<State>,
    client: Arc<crate::celmux::Client>,
    command: crate::relay::Command,
    line: String,
    agent_id: String,
}

impl Dispatch {
    /// Whether the command was addressed to this agent.
    fn target_matches(&self) -> bool {
        // An empty target predates per-agent routing; this gateway only ever had
        // one agent, so it is its own.
        self.command.target_agent_id.is_empty() || self.command.target_agent_id == self.agent_id
    }

    fn run(self) {
        // A command that named another agent is not this agent's to run. Refusing
        // it is the difference between "the phone asked the wrong device" and a
        // command silently executing here.
        if !self.target_matches() {
            self.state
                .complete(&self.command.command_id, "failed", "命令目标不是本 Agent");
            return;
        }
        // The phone names the slot it wants when it has several, which is how one
        // gateway serves more than one card. An unnamed slot is this agent's own.
        let line = if self.command.sim_account.is_empty() {
            self.line.clone()
        } else {
            self.command.sim_account.replace("%23", "#")
        };
        let outcome = match self.command.kind.as_str() {
            "dial" => self.client.dial(&line, &self.command.number).map(|_| ()),
            "send_sms" => self
                .client
                .send_sms(&line, &self.command.number, &self.command.message)
                .map(|_| ()),
            // Call actions name the call the phone is already on, which this side
            // resolves from the live registry rather than from the command.
            action @ ("answer" | "hangup" | "reject" | "dtmf") => {
                let call_id = self
                    .client
                    .calls()
                    .ok()
                    .and_then(|value| command_call_id(&value))
                    .unwrap_or_default();
                // A relay command has no field of its own for a key, so the app
                // puts it in `number`: `VoIPPushController.sendCloudDTMF`
                // enqueues `type: "dtmf", number: digit, message: nil`. Reading
                // `message` here would have looked right and found nothing.
                let digits = if action == "dtmf" {
                    self.command.number.as_str()
                } else {
                    ""
                };
                self.client
                    .call_action_with_digits(action, &call_id, digits)
                    .map(|_| ())
            }
            other => {
                self.state.complete(
                    &self.command.command_id,
                    "failed",
                    &format!("不支持的命令: {other}"),
                );
                return;
            }
        };
        match outcome {
            Ok(()) => self
                .state
                .complete(&self.command.command_id, "completed", ""),
            Err(error) => {
                self.state
                    .complete(&self.command.command_id, "failed", &error.to_string())
            }
        }
    }
}

/// The call a command action applies to: the one currently up.
fn command_call_id(value: &Value) -> Option<String> {
    let rows = value
        .as_array()
        .or_else(|| value.get("calls").and_then(Value::as_array))?;
    rows.iter().find_map(|row| {
        let state = row.get("state").and_then(Value::as_str)?;
        if !matches!(state, "active" | "ringing" | "dialing") {
            return None;
        }
        row.get("id").and_then(|value| match value {
            Value::Number(number) => Some(number.to_string()),
            Value::String(text) => Some(text.clone()),
            _ => None,
        })
    })
}

/// What this relay reports about the agent it fronts.
///
/// The name comes from the exposed line, because that is what the phone shows and
/// which card a call would go out on. It is computed per request rather than
/// cached: exposing a different line or changing a card renames the agent, and a
/// stale name is what makes an operator look at the wrong device.
fn report(context: &Context, fleet: &Arc<Fleet>) -> AgentReport {
    let agent = fleet.list().first().cloned();
    let name = agent.as_ref().map(|agent| agent.name()).unwrap_or_default();
    // The number comes from the line the agent carries, which only Celmux knows.
    // An unreachable Celmux leaves it empty rather than failing the directory: a
    // phone that cannot see its device number is better off than one that cannot
    // see the device at all. Expose-all agents have no stored line list, so the
    // first exposed line with a number is used instead of none.
    let exposed: Vec<crate::celmux::Line> = context
        .client
        .lines()
        .unwrap_or_default()
        .into_iter()
        .filter(|line| agent.as_ref().is_some_and(|a| a.exposes(&line.line_id)))
        .collect();
    let preferred = agent.as_ref().and_then(|agent| {
        agent
            .lines()
            .into_iter()
            .next()
            .and_then(|first| exposed.iter().find(|line| line.line_id == first).cloned())
    });
    let number = preferred
        .into_iter()
        .chain(exposed.iter().cloned())
        .map(|line| line.local_phone)
        .find(|number| !number.trim().is_empty())
        .unwrap_or_default();
    // The same slot list the direct control plane reports, from the same function.
    // Two producers of `sim_slots` would drift, and the phone reads whichever
    // connection it happens to be on: a card missing from one path and present in
    // the other is how a call gets placed on the wrong subscription.
    let sim_slots = exposed.iter().map(crate::control_api::sim_slot).collect();
    AgentReport {
        id: context.agent_id().clone(),
        name,
        model: "celmux".to_owned(),
        number,
        version: context.plugin_version.clone(),
        at_ok: true,
        sim_slots,
    }
}

fn authenticated(context: &Context, body: &Value) -> bool {
    let device_id = body.get("device_id").and_then(Value::as_str).unwrap_or("");
    let secret = body
        .get("device_secret")
        .and_then(Value::as_str)
        .unwrap_or("");
    context.state.authenticates(device_id, secret)
}

fn body_of(request: &Request) -> Result<Value, Response> {
    serde_json::from_slice(&request.body).map_err(|error| {
        Response::error(
            400,
            "Bad Request",
            "bad_request",
            &format!("请求格式错误: {error}"),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(method: &str, path: &str, body: Value) -> Request {
        Request {
            method: method.to_owned(),
            path: path.to_owned(),
            query: String::new(),
            headers: std::collections::HashMap::new(),
            body: body.to_string().into_bytes(),
        }
    }

    /// A fleet with one agent, paired as `device_id`.
    ///
    /// The relay routes now distinguish the paired phone from a device that merely
    /// registered, so a test about the paired phone's own behaviour needs one.
    fn paired_fleet(device_id: &str) -> Arc<Fleet> {
        let fleet = Arc::new(Fleet::default());
        fleet
            .reconcile(vec![crate::agents::AgentConfig {
                lines: vec!["line-1".to_owned()],
                expose_all_lines: false,
                name: "Celmux".to_owned(),
                id: "celmux".to_owned(),
            }])
            .expect("fleet");
        for agent in fleet.list() {
            agent.set_relay_credentials(
                device_id.to_owned(),
                "paired-secret".to_owned(),
                String::new(),
            );
        }
        fleet
    }

    fn context() -> Context {
        Context {
            sms_deliveries: Arc::new(std::sync::Mutex::new(std::collections::BTreeMap::new())),
            // A relay of its own on a port nothing listens on: the routes under
            // test answer locally and never reach the agent side.
            agent: Arc::new(crate::relay_agent::Agent::new(
                crate::relay_agent::Target::from_mode("", "", 1),
                crate::relay_agent::Credentials::default(),
                "celmux",
            )),
            // No key in these tests: the routes under test do not push, and the
            // ones that report push readiness are asserting the no-key answer.
            live: Arc::new(std::sync::RwLock::new(LiveConfig {
                agent_id: "celmux".to_owned(),
                pcm_port: 8643,
                default_line: "读卡器1".to_owned(),
                pusher: Some(Arc::new(crate::apns::Pusher::new(
                    "",
                    "",
                    "",
                    "com.test.app",
                    false,
                ))),
            })),
            state: Arc::new(State::default()),
            client: Arc::new(crate::celmux::Client::new(
                "http://127.0.0.1:1".to_owned(),
                "unused".to_owned(),
                "airsim".to_owned(),
                None,
            )),
            plugin_version: env!("CARGO_PKG_VERSION").to_owned(),
        }
    }

    fn body_of_response(response: &Response) -> Value {
        serde_json::from_slice(&response.body).unwrap()
    }

    /// `healthz` is checked verbatim by the phone: a wrong service name makes it
    /// treat this relay as the wrong server rather than a broken one.
    #[test]
    fn healthz_answers_the_service_name_the_phone_requires() {
        let context = context();
        let fleet = Arc::new(Fleet::default());
        let response = handle(&context, &fleet, &request("GET", "/healthz", json!({}))).unwrap();
        let body = body_of_response(&response);
        assert_eq!(body["ok"], json!(true));
        assert_eq!(body["service"], json!(SERVICE));
        assert!(!body["version"].as_str().unwrap_or("").is_empty());
        assert_eq!(body["capabilities"]["agent_command_routing"], json!(1));
    }

    /// Registration stores the credentials the phone generated, and a status
    /// query without them is refused rather than answered with a directory.
    #[test]
    fn the_directory_is_refused_without_the_registered_credentials() {
        let context = context();
        let fleet = paired_fleet("d1");

        let registered = handle(
            &context,
            &fleet,
            &request(
                "POST",
                "/v1/devices/register",
                json!({"device_id": "d1", "device_secret": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "voip_token": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}),
            ),
        )
        .unwrap();
        assert_eq!(body_of_response(&registered)["registered"], json!(true));

        let anonymous = handle(
            &context,
            &fleet,
            &request("POST", "/v1/devices/status", json!({"device_id": "d1", "device_secret": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", "voip_token": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"})),
        )
        .unwrap();
        assert_eq!(anonymous.status, 401);

        let directory = handle(
            &context,
            &fleet,
            &request("POST", "/v1/devices/status", json!({"device_id": "d1", "device_secret": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "voip_token": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"})),
        )
        .unwrap();
        let body = body_of_response(&directory);
        assert_eq!(body["agents"][0]["agent_id"], json!("celmux"));
        assert_eq!(body["capabilities"]["agent_command_routing"], json!(1));
    }

    /// A heartbeat is what makes the agent online; the phone reports an agent
    /// whose heartbeat is stale as offline, so this is the one state the
    /// directory must not guess.
    #[test]
    fn a_heartbeat_is_what_makes_the_agent_online() {
        let context = context();
        let fleet = paired_fleet("d1");
        context
            .state
            .register(&json!({"device_id": "d1", "device_secret": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "voip_token": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}));
        let credentials = json!({"device_id": "d1", "device_secret": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "voip_token": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"});

        let before = body_of_response(
            &handle(
                &context,
                &fleet,
                &request("POST", "/v1/devices/status", credentials.clone()),
            )
            .unwrap(),
        );
        assert_eq!(before["cloud_online"], json!(false));

        let beat = handle(
            &context,
            &fleet,
            &request(
                "POST",
                "/v1/events/heartbeat",
                json!({"device_id": "d1", "device_secret": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "at_ok": true}),
            ),
        )
        .unwrap();
        assert_eq!(beat.status, 200);

        let after = body_of_response(
            &handle(
                &context,
                &fleet,
                &request("POST", "/v1/devices/status", credentials),
            )
            .unwrap(),
        );
        assert_eq!(after["cloud_online"], json!(true));
        assert_eq!(after["agents"][0]["cloud_online"], json!(true));
    }

    /// A registration is trusted by its credential, not by a shared path.
    ///
    /// The phone derives `device_id` from SHA-256 over its `device_secret`, so an
    /// id is not a name it picks: re-presenting a known id has to present the same
    /// secret. That is the upstream relay's rule, and it replaced a shared path
    /// segment - which defended the port but could not tell a second legitimate
    /// device from an intruder - and a first-registration lock, which shut the
    /// port behind the first phone.
    #[test]
    fn a_known_device_must_present_its_own_secret_and_a_new_one_is_let_in() {
        let context = context();
        let fleet = Arc::new(Fleet::default());
        let register = |body: serde_json::Value| {
            handle(
                &context,
                &fleet,
                &request("POST", "v1/devices/register", body),
            )
        };

        let accepted = register(json!({
            "device_id": "d1",
            "device_secret": "0123456789abcdef0123",
            "voip_token": "a".repeat(64),
        }))
        .expect("route exists");
        assert_eq!(body_of_response(&accepted)["registered"], json!(true));

        // The same id with a different secret is an impostor.
        let impostor = register(json!({
            "device_id": "d1",
            "device_secret": "ffffffffffffffffffff",
            "voip_token": "b".repeat(64),
        }))
        .expect("route exists");
        assert_eq!(impostor.status, 403);

        // A different phone is a different id with its own credential, and the
        // port is not closed to it: two devices may share one relay.
        let second = register(json!({
            "device_id": "d2",
            "device_secret": "abcdef0123456789abcd",
            "voip_token": "c".repeat(64),
        }))
        .expect("route exists");
        assert_eq!(body_of_response(&second)["registered"], json!(true));
    }

    /// The phone only writes APNs credentials when a gateway says it does not
    /// keep its pairing locally. Saying so here is what stops that write; the
    /// relay has nowhere to put a token and sends no pushes.
    #[test]
    fn push_status_tells_the_phone_to_keep_its_pairing_local() {
        let context = context();
        let fleet = Arc::new(Fleet::default());
        let status = handle(
            &context,
            &fleet,
            &request("GET", "api/push/status", json!({})),
        )
        .unwrap();
        let body = body_of_response(&status);
        assert_eq!(body["local_mode"], json!(true));
        // No ready push channel, and no relay address for the phone to call back:
        // both are part of how the phone decides the pairing stays local.
        assert_eq!(body["call_push_ready"], json!(false));
        assert_eq!(body["message_push_ready"], json!(false));
        assert_eq!(body["relay_url"], json!(""));

        // A push registration is accepted and honestly ignored.
        let registered = handle(
            &context,
            &fleet,
            &request("POST", "api/push/register", json!({"voip_token": "abc"})),
        )
        .unwrap();
        assert_eq!(body_of_response(&registered)["registered"], json!(false));
    }

    /// Turning the cloud path on makes the agent online at once, so the
    /// directory the phone reads next is not empty for a full heartbeat interval.
    #[test]
    fn enabling_cloud_mode_reports_this_agent_online_immediately() {
        let context = context();
        let fleet = Arc::new(Fleet::default());
        assert!(!context.state.online());
        let response = handle(
            &context,
            &fleet,
            &request("POST", "api/push/mode", json!({"enabled": true})),
        )
        .unwrap();
        assert_eq!(response.status, 200);
        assert!(context.state.online());
    }

    /// A route this relay does not serve is not its business: the settings
    /// listener still has to answer its own paths.
    #[test]
    fn another_path_is_left_to_the_next_handler() {
        let context = context();
        let fleet = Arc::new(Fleet::default());
        assert!(handle(&context, &fleet, &request("GET", "/api/status", json!({}))).is_none());
        // The right path with the wrong method is an error, not a fall-through.
        let wrong = handle(
            &context,
            &fleet,
            &request("GET", "/v1/devices/status", json!({})),
        )
        .unwrap();
        assert_eq!(wrong.status, 405);
    }
    /// A status-notification shape buys nothing.
    ///
    /// Upstream's relay recognizes its own status notifications by the exact
    /// `{event, role}` pair, and a body carrying an action or an identity on top
    /// still goes through the ordinary validation. This gateway has no such
    /// notification route at all, so what has to hold here is the other half of
    /// that rule: the shape of a body never stands in for the device credential -
    /// not with the exact two fields, and not with an action or an identity added
    /// to them. Every route that changes something - the heartbeat the directory
    /// reads, a dial, a call action - stays closed without one.
    #[test]
    fn a_status_notification_shape_is_no_credential() {
        let context = context();
        let fleet = paired_fleet("paired-phone");
        for (path, body) in [
            // The exact shape, and the same shape with an action and an identity
            // added - the two bodies a shortcut would be tempted to recognize.
            (
                "/v1/events/heartbeat",
                json!({"event": "call_state", "role": "iphone"}),
            ),
            (
                "/v1/events/heartbeat",
                json!({"event": "call_state", "role": "iphone", "action": "answer", "device_id": "paired-phone"}),
            ),
            (
                "/v1/events/call",
                json!({"event": "incoming_call", "role": "iphone"}),
            ),
            (
                "/v2/commands/enqueue",
                json!({"event": "call_state", "role": "iphone", "action": "dial", "device_id": "paired-phone", "number": "100"}),
            ),
            (
                "/v2/calls/0f0e0d0c-0b0a-4908-8706-050403020100/actions",
                json!({"event": "call_state", "role": "iphone", "action": "answer", "device_id": "paired-phone"}),
            ),
        ] {
            let response = handle(&context, &fleet, &request("POST", path, body.clone()))
                .unwrap_or_else(|| panic!("{path} 应当是 relay 路由"));
            assert_eq!(response.status, 401, "{path} {body} 没有凭据就不能生效");
        }
    }

    /// A registered stranger may not act on the lines.
    ///
    /// This is the gap that open registration leaves: any id that registers knows
    /// its own secret, so a credential check passes for it. What it cannot have is
    /// the identity the operator paired - that one was read off a screen. Without
    /// this check a stranger dials out on the operator's SIM.
    #[test]
    fn a_stranger_who_registered_cannot_dial() {
        let context = context();
        // One agent, paired as "paired-phone" - the identity an operator read off
        // a screen.
        let fleet = Arc::new(Fleet::default());
        fleet
            .reconcile(vec![crate::agents::AgentConfig {
                lines: vec!["line-1".to_owned()],
                expose_all_lines: false,
                name: "Celmux".to_owned(),
                id: "celmux".to_owned(),
            }])
            .expect("fleet");
        for agent in fleet.list() {
            agent.set_relay_credentials(
                "paired-phone".to_owned(),
                "paired-secret".to_owned(),
                String::new(),
            );
        }

        // The stranger registers: that succeeds, and it is not the problem.
        let stranger = "stranger";
        let registered = handle(
            &context,
            &fleet,
            &request(
                "POST",
                "v1/devices/register",
                json!({
                    "device_id": stranger,
                    "device_secret": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                    "voip_token": "a".repeat(64),
                }),
            ),
        )
        .expect("route exists");
        assert_eq!(body_of_response(&registered)["registered"], json!(true));

        // Acting on a line is refused, with a reason the operator can act on.
        let refused = handle(
            &context,
            &fleet,
            &request(
                "POST",
                "v2/commands/enqueue",
                json!({
                    "device_id": stranger,
                    "device_secret": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                    "command_id": "probe",
                    "type": "dial",
                    "number": "+447469192531",
                }),
            ),
        )
        .expect("route exists");
        assert_eq!(refused.status, 403);
        assert_eq!(
            body_of_response(&refused)["code"],
            json!("not_paired"),
            "拒绝原因必须说明是未配对，而不是凭据错误"
        );
    }

    /// A registered stranger learns nothing about the operator's line.
    ///
    /// The directory names the number and the carrier, and the heartbeat is what
    /// the phone trusts to know whether this agent is alive. Neither belongs to a
    /// device that only registered - registration is open by design, so a device
    /// that passed it has proved nothing beyond knowing its own secret.
    #[test]
    fn a_stranger_reads_no_directory_and_cannot_report_a_heartbeat() {
        let context = context();
        let fleet = paired_fleet("paired-phone");
        let stranger = "intruder";
        let secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let credentials = json!({"device_id": stranger, "device_secret": secret});

        // Registration itself succeeds: that is how a second device joins.
        let registered = handle(
            &context,
            &fleet,
            &request(
                "POST",
                "v1/devices/register",
                json!({
                    "device_id": stranger,
                    "device_secret": secret,
                    "voip_token": "d".repeat(64),
                }),
            ),
        )
        .expect("route exists");
        assert_eq!(body_of_response(&registered)["registered"], json!(true));

        // The directory answers, but with nothing in it - no number, no carrier.
        let directory = handle(
            &context,
            &fleet,
            &request("POST", "v1/devices/status", credentials.clone()),
        )
        .expect("route exists");
        let body = body_of_response(&directory);
        assert_eq!(body["agents"], json!([]), "陌生人不应看到任何 agent");
        assert_eq!(body["cloud_online"], json!(false));

        // A heartbeat is refused, so a stranger cannot make this agent look alive
        // or dead to the phone that actually paired.
        let beat = handle(
            &context,
            &fleet,
            &request("POST", "v1/events/heartbeat", credentials),
        )
        .expect("route exists");
        assert_eq!(beat.status, 403);
    }

    /// The dial response carries what the phone's control client requires.
    ///
    /// `call_uuid` has to parse as a UUID: the client does
    /// `UUID(uuidString: envelope.callUUID)` and drops the call when that fails,
    /// which surfaces as "missing call_uuid". The same identity has to come back
    /// for a retried enqueue, or the phone treats the retry as a second call.
    #[test]
    fn a_dial_returns_a_usable_call_identity() {
        let uuid = call_uuid_for("6f1e2d3c-1111-2222-3333-444455556666");
        assert!(is_uuid(&uuid), "call_uuid 必须是合法 UUID: {uuid}");
        assert_eq!(
            uuid,
            call_uuid_for("6f1e2d3c-1111-2222-3333-444455556666"),
            "同一 command 重试必须复用同一个 call_uuid"
        );
        assert_ne!(
            uuid,
            call_uuid_for("00000000-0000-0000-0000-000000000000"),
            "不同 command 必须得到不同 call_uuid"
        );

        // The format check the phone applies.
        assert!(is_uuid("a064765c-d0d9-4e8d-96e3-636ba9137f44"));
        assert!(!is_uuid("probe-2093624"), "非 UUID 必须被拒绝");
        assert!(!is_uuid("a064765cd0d94e8d96e3636ba9137f44"));
    }
    /// The push sender can be replaced while the process runs.
    ///
    /// A key pasted into the settings page used to need a restart, and a restart
    /// drops the phone's registration - so the operator saw "saved" and nothing
    /// rang. The sender lives behind the same lock as the rest of the live
    /// configuration, and readers take the current one.
    #[test]
    fn the_pusher_can_be_replaced_at_runtime() {
        let context = context();
        let before = context.pusher().host().to_owned();
        assert!(
            context.pusher().status().reason().is_some(),
            "没有密钥时应当说明为什么不能推送"
        );

        if let Ok(mut live) = context.live.write() {
            live.pusher = Some(Arc::new(crate::apns::Pusher::new(
                "not-a-real-key",
                "KEYID12345",
                "TEAMID1234",
                "com.test.app",
                true,
            )));
        }

        assert_ne!(
            context.pusher().host(),
            before.as_str(),
            "换到沙盒后主机名应当改变"
        );
        assert!(
            context.pusher().host().contains("sandbox"),
            "沙盒环境的推送主机名带 sandbox"
        );
    }
}
