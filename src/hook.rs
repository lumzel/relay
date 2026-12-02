// lumzel:bots#relay-hook
//! Stateless Webhook entry (`POST /hook/{token}`).
//!
//! Strict ADR-0022 stateless boundary:
//! - Completely separate from `relay/src/bot.rs` (MCP access reverse proxy).
//! - Verifies HMAC-SHA256 in constant time (`subtle::ConstantTimeEq`).
//! - Never buffers or persists offline webhooks on disk or in memory; returns `503` immediately
//!   when the target Host is offline.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::extract::{Path, Request, State};
use axum::http::header::{CONTENT_LENGTH, RETRY_AFTER};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::{STANDARD as B64, STANDARD_NO_PAD as B64_NO_PAD};
use base64::Engine;
use lumzel_frame::proof::{self, Challenge};
use lumzel_frame::{host_id, PublicKey, StaticSecret};
use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::inbox::HttpDispatchError;
use crate::limits::PeerAddr;
use crate::ops::AppState;

/// Default maximum Webhook request body size (1 MiB).
pub const MAX_WEBHOOK_BODY_BYTES: usize = 1024 * 1024;
const HOOK_DISPATCH_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum allowed clock skew for Standard Webhooks timestamps (5 minutes).
const STANDARD_WEBHOOK_TOLERANCE_SECS: u64 = 300;
const MAX_HOOKS_PER_HOST: usize = 256;
const MAX_TOTAL_HOOKS: usize = 16_384;
const HOOK_CHALLENGE_TTL: Duration = Duration::from_secs(30);
const MAX_HOOK_CHALLENGES: usize = 4_096;

const ALLOWED_HOOK_HEADERS: &[&str] = &[
    "content-type",
    "x-github-event",
    "x-github-delivery",
    "x-hub-signature-256",
    "linear-event",
    "linear-delivery",
    "linear-signature",
    "x-lumzel-webhook-source",
    "x-lumzel-webhook-event",
    "x-lumzel-webhook-delivery",
    "x-lumzel-signature-256",
    "user-agent",
    "webhook-id",
    "webhook-timestamp",
    "webhook-signature",
    "x-mcp-subscription-id",
    "x-composio-signature",
    "stripe-signature",
    "sentry-hook-signature",
];

#[derive(Debug, Clone)]
pub struct WebhookBinding {
    pub host_id: String,
    pub secret: Vec<u8>,
}

/// In-memory routing bindings (`token -> (host_id, hmac_secret)`).
/// Holds routing metadata only; never stores or queues webhook payloads.
#[derive(Default, Debug)]
pub struct WebhookRegistry {
    bindings: HashMap<String, WebhookBinding>,
}

impl WebhookRegistry {
    pub fn register(
        &mut self,
        token: impl Into<String>,
        host_id: impl Into<String>,
        secret: impl Into<Vec<u8>>,
    ) {
        self.bindings.insert(
            token.into(),
            WebhookBinding {
                host_id: host_id.into(),
                secret: secret.into(),
            },
        );
    }

    pub fn unregister(&mut self, token: &str) -> bool {
        self.bindings.remove(token).is_some()
    }

    /// Replaces the set of webhook bindings owned by `host_id` with `entries`.
    /// Never overwrites a token owned by a different `host_id`.
    pub fn sync_for_host(
        &mut self,
        host_id: &str,
        entries: Vec<(String, Vec<u8>)>,
    ) -> (usize, usize) {
        let mut desired: HashMap<String, Vec<u8>> = HashMap::new();
        for (token, secret) in entries.into_iter().take(MAX_HOOKS_PER_HOST) {
            let trimmed = token.trim();
            if trimmed.is_empty() || secret.is_empty() {
                continue;
            }
            desired.insert(trimmed.to_owned(), secret);
        }

        let desired_keys: HashSet<&str> = desired.keys().map(String::as_str).collect();
        let stale: Vec<String> = self
            .bindings
            .iter()
            .filter(|(tok, b)| b.host_id == host_id && !desired_keys.contains(tok.as_str()))
            .map(|(tok, _)| tok.clone())
            .collect();
        let mut unregistered = 0usize;
        for tok in stale {
            if self.unregister(&tok) {
                unregistered += 1;
            }
        }

        let mut registered = 0usize;
        for (token, secret) in desired {
            if let Some(existing) = self.bindings.get(&token) {
                if existing.host_id != host_id {
                    continue;
                }
            } else if self.bindings.len() >= MAX_TOTAL_HOOKS {
                break;
            }
            self.register(token, host_id.to_owned(), secret);
            registered += 1;
        }
        (registered, unregistered)
    }

    pub fn lookup(&self, token: &str) -> Option<&WebhookBinding> {
        self.bindings.get(token)
    }

    pub fn len(&self) -> usize {
        self.bindings.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bindings.is_empty()
    }
}

struct PendingHookChallenge {
    relay_secret: StaticSecret,
    challenge: Challenge,
    expires_at: Instant,
}

/// Bounded single-use DH challenge store for authenticated Host webhook sync requests.
#[derive(Default)]
pub(crate) struct HookChallenges {
    pending: HashMap<String, PendingHookChallenge>,
}

impl HookChallenges {
    pub(crate) fn issue(&mut self) -> (String, [u8; 32], [u8; 32]) {
        let now = Instant::now();
        self.pending.retain(|_, entry| entry.expires_at > now);
        if self.pending.len() >= MAX_HOOK_CHALLENGES {
            if let Some(oldest) = self
                .pending
                .iter()
                .min_by_key(|(_, entry)| entry.expires_at)
                .map(|(k, _)| k.clone())
            {
                self.pending.remove(&oldest);
            }
        }
        let mut id_bytes = [0u8; 16];
        OsRng.fill_bytes(&mut id_bytes);
        let id = B64_NO_PAD.encode(id_bytes);
        let (relay_secret, challenge) = proof::challenge();
        let key_bytes = challenge.key.to_bytes();
        let nonce_bytes = challenge.nonce;
        self.pending.insert(
            id.clone(),
            PendingHookChallenge {
                relay_secret,
                challenge,
                expires_at: now + HOOK_CHALLENGE_TTL,
            },
        );
        (id, key_bytes, nonce_bytes)
    }

    pub(crate) fn take(&mut self, id: &str) -> Option<(StaticSecret, Challenge)> {
        let now = Instant::now();
        self.pending.retain(|_, entry| entry.expires_at > now);
        let entry = self.pending.remove(id)?;
        if entry.expires_at <= now {
            return None;
        }
        Some((entry.relay_secret, entry.challenge))
    }
}

/// Computes RFC 2104 HMAC-SHA256 for an arbitrary-length secret.
// lumzel:bots#relay-hook
pub fn compute_hmac_sha256(secret: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if secret.len() > 64 {
        let hashed = Sha256::digest(secret);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..secret.len()].copy_from_slice(secret);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(payload);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    outer.finalize().into()
}

fn decode_hex_32(raw: &str) -> Option<[u8; 32]> {
    let bytes = raw.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, chunk) in bytes.chunks_exact(2).enumerate() {
        let hi = match chunk[0] {
            b'0'..=b'9' => chunk[0] - b'0',
            b'a'..=b'f' => chunk[0] - b'a' + 10,
            b'A'..=b'F' => chunk[0] - b'A' + 10,
            _ => return None,
        };
        let lo = match chunk[1] {
            b'0'..=b'9' => chunk[1] - b'0',
            b'a'..=b'f' => chunk[1] - b'a' + 10,
            b'A'..=b'F' => chunk[1] - b'A' + 10,
            _ => return None,
        };
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn extract_signature_bytes(headers: &HeaderMap) -> Option<[u8; 32]> {
    // GitHub App: `X-Hub-Signature-256: sha256=<hex>`
    if let Some(val) = headers
        .get("x-hub-signature-256")
        .and_then(|v| v.to_str().ok())
    {
        let hex = val.trim().strip_prefix("sha256=")?;
        return decode_hex_32(hex);
    }
    // Linear: `Linear-Signature: <hex>`
    if let Some(val) = headers
        .get("linear-signature")
        .and_then(|v| v.to_str().ok())
    {
        let trimmed = val.trim();
        let hex = trimmed.strip_prefix("sha256=").unwrap_or(trimmed);
        return decode_hex_32(hex);
    }
    // Generic Lumzel Webhook: `X-Lumzel-Signature-256: sha256=<hex>` or `<hex>`
    if let Some(val) = headers
        .get("x-lumzel-signature-256")
        .and_then(|v| v.to_str().ok())
    {
        let trimmed = val.trim();
        let hex = trimmed.strip_prefix("sha256=").unwrap_or(trimmed);
        return decode_hex_32(hex);
    }
    None
}

fn decode_standard_webhook_secret(secret: &[u8]) -> Option<Vec<u8>> {
    if let Some(rest) = secret.strip_prefix(b"whsec_") {
        B64.decode(rest).or_else(|_| B64_NO_PAD.decode(rest)).ok()
    } else {
        Some(secret.to_vec())
    }
}

fn verify_standard_webhook(secret: &[u8], payload: &[u8], headers: &HeaderMap) -> bool {
    let Some(webhook_id) = headers
        .get("webhook-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return false;
    };
    let Some(webhook_timestamp) = headers
        .get("webhook-timestamp")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
    else {
        return false;
    };
    let Some(webhook_signature) = headers
        .get("webhook-signature")
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };

    let Ok(ts) = webhook_timestamp.parse::<i64>() else {
        return false;
    };
    let Ok(now_duration) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return false;
    };
    let Ok(now) = i64::try_from(now_duration.as_secs()) else {
        return false;
    };
    if now.abs_diff(ts) > STANDARD_WEBHOOK_TOLERANCE_SECS {
        return false;
    }

    let Some(key) = decode_standard_webhook_secret(secret) else {
        return false;
    };

    let prefix = format!("{webhook_id}.{webhook_timestamp}.");
    let mut signed_content = Vec::with_capacity(prefix.len() + payload.len());
    signed_content.extend_from_slice(prefix.as_bytes());
    signed_content.extend_from_slice(payload);

    let expected_mac = compute_hmac_sha256(&key, &signed_content);
    let expected_b64 = B64.encode(expected_mac);
    let expected_bytes = expected_b64.as_bytes();

    let mut matched = false;
    for token in webhook_signature.split_whitespace() {
        if let Some(sig) = token.strip_prefix("v1,") {
            if bool::from(expected_bytes.ct_eq(sig.as_bytes())) {
                matched = true;
            }
        }
    }
    matched
}

/// Verifies a Webhook HMAC-SHA256 signature header in constant time.
// lumzel:bots#relay-hook
pub fn verify_hmac_sha256(secret: &[u8], payload: &[u8], headers: &HeaderMap) -> bool {
    if headers.contains_key("webhook-signature")
        && headers.contains_key("webhook-id")
        && headers.contains_key("webhook-timestamp")
    {
        return verify_standard_webhook(secret, payload, headers);
    }
    let Some(provided) = extract_signature_bytes(headers) else {
        return false;
    };
    let expected = compute_hmac_sha256(secret, payload);
    bool::from(expected.ct_eq(&provided))
}

/// Mounts `POST /hook/{token}`.
// lumzel:bots#relay-hook
pub fn router() -> Router<AppState> {
    Router::new().route("/hook/{token}", post(handle_hook))
}

/// Mounts authenticated Host webhook sync endpoints (`GET /host/hooks/challenge`, `POST /host/hooks/sync`).
// lumzel:bots#relay-hook
pub fn host_hooks_router() -> Router<AppState> {
    Router::new()
        .route("/host/hooks/challenge", get(handle_hook_challenge))
        .route("/host/hooks/sync", post(handle_hook_sync))
}

async fn handle_hook_challenge(
    State(state): State<AppState>,
    peer: PeerAddr,
    headers: HeaderMap,
) -> Response {
    let Some(_permit) = state.limits().try_acquire_http(peer.0, &headers) else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    let (challenge_id, key_bytes, nonce_bytes) = state.hook_challenges().issue();
    Json(json!({
        "challenge_id": challenge_id,
        "key": B64.encode(key_bytes),
        "nonce": B64.encode(nonce_bytes),
    }))
    .into_response()
}

async fn handle_hook_sync(
    State(state): State<AppState>,
    peer: PeerAddr,
    headers: HeaderMap,
    Json(req): Json<Value>,
) -> Response {
    let Some(_permit) = state.limits().try_acquire_http(peer.0, &headers) else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    let Some(challenge_id) = req.get("challenge_id").and_then(Value::as_str) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Some(host_pub_b64) = req.get("host_pub").and_then(Value::as_str) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Some(proof_b64) = req.get("proof").and_then(Value::as_str) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Some((relay_secret, challenge)) = state.hook_challenges().take(challenge_id) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Ok(pub_bytes) = B64.decode(host_pub_b64) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Ok(host_pub) = PublicKey::from_bytes(&pub_bytes) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Ok(proof_vec) = B64.decode(proof_b64) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Ok(proof_bytes): Result<[u8; 32], _> = proof_vec.try_into() else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if !proof::verify(&relay_secret, &challenge, &host_pub, &proof_bytes) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let derived_host = host_id(&host_pub);
    let entries: Vec<(String, Vec<u8>)> = req
        .get("hooks")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    let token = item.get("token")?.as_str()?.to_owned();
                    let secret = item.get("secret")?.as_str()?.as_bytes().to_vec();
                    Some((token, secret))
                })
                .collect()
        })
        .unwrap_or_default();
    let (registered, unregistered) = state.sync_hooks_for_host(&derived_host, entries);
    Json(json!({
        "ok": true,
        "host": derived_host,
        "registered": registered,
        "unregistered": unregistered,
    }))
    .into_response()
}

fn service_unavailable() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        [(RETRY_AFTER, HeaderValue::from_static("30"))],
    )
        .into_response()
}

async fn handle_hook(
    State(state): State<AppState>,
    peer: PeerAddr,
    Path(token): Path<String>,
    req: Request,
) -> Response {
    let Some(_permit) = state.limits().try_acquire_http(peer.0, req.headers()) else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };

    let Some(binding) = state.lookup_hook(&token) else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let max_body = state.hook_max_body_bytes();
    if let Some(len_hdr) = req
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
    {
        if len_hdr > max_body {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        }
    }

    let headers = req.headers().clone();
    let Ok(body_bytes) = axum::body::to_bytes(req.into_body(), max_body).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };

    if !verify_hmac_sha256(&binding.secret, &body_bytes, &headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }

    let mut forwarded_headers = HashMap::new();
    for &name in ALLOWED_HOOK_HEADERS {
        if let Some(val) = headers.get(name).and_then(|v| v.to_str().ok()) {
            forwarded_headers.insert(name.to_owned(), val.to_owned());
        }
    }
    forwarded_headers.insert("x-lumzel-untrusted".to_owned(), "true".to_owned());

    let encoded_body = B64.encode(&body_bytes);
    let path = format!("/hook/{token}");

    let (id, rx) =
        match state.dispatch_hook(&binding.host_id, path, forwarded_headers, encoded_body) {
            Ok(pair) => pair,
            Err(
                HttpDispatchError::Offline
                | HttpDispatchError::Unavailable
                | HttpDispatchError::NotFound
                | HttpDispatchError::Busy,
            ) => {
                return service_unavailable();
            }
        };

    match tokio::time::timeout(HOOK_DISPATCH_TIMEOUT, rx).await {
        Ok(Ok(res)) if (200..300).contains(&res.status) => {
            if let Ok(raw) = B64.decode(&res.body) {
                if let Ok(json_body) = serde_json::from_slice::<serde_json::Value>(&raw) {
                    if json_body
                        .get("challenge")
                        .and_then(|v| v.as_str())
                        .is_some()
                    {
                        let status = StatusCode::from_u16(res.status).unwrap_or(StatusCode::OK);
                        return (
                            status,
                            [(
                                axum::http::header::CONTENT_TYPE,
                                HeaderValue::from_static("application/json"),
                            )],
                            raw,
                        )
                            .into_response();
                    }
                }
            }
            StatusCode::ACCEPTED.into_response()
        }
        Ok(Ok(res)) if (400..500).contains(&res.status) => StatusCode::from_u16(res.status)
            .unwrap_or(StatusCode::BAD_GATEWAY)
            .into_response(),
        Ok(Ok(_)) | Ok(Err(_)) | Err(_) => {
            state.cancel_http(id);
            service_unavailable()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::net::SocketAddr;
    use std::time::Duration;

    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;
    use futures_util::{SinkExt, StreamExt};
    use lumzel_frame::proof::{respond, Challenge};
    use lumzel_frame::{host_id, Identity, PublicKey};
    use serde_json::{json, Value};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio::time::timeout;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_tungstenite::tungstenite::Message;
    use tokio_tungstenite::WebSocketStream;

    type Ws = WebSocketStream<TcpStream>;

    fn hex_encode(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            out.push_str(&format!("{b:02x}"));
        }
        out
    }

    async fn spawn_with_state(state: AppState) -> (SocketAddr, AppState) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let bg = state.clone();
        tokio::spawn(async move {
            crate::serve(listener, bg).await.unwrap();
        });
        (addr, state)
    }

    async fn register_host(addr: SocketAddr, host: &Identity) -> (Ws, String) {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let req = format!("ws://{addr}/host").into_client_request().unwrap();
        let (mut ws, _) = tokio_tungstenite::client_async(req, tcp).await.unwrap();

        let msg: Value = match timeout(Duration::from_secs(2), ws.next()).await {
            Ok(Some(Ok(Message::Text(text)))) => serde_json::from_str(text.as_str()).unwrap(),
            other => panic!("expected challenge, got {other:?}"),
        };
        assert_eq!(msg["t"], "challenge");
        let key_b = B64.decode(msg["key"].as_str().unwrap()).unwrap();
        let nonce_b = B64.decode(msg["nonce"].as_str().unwrap()).unwrap();
        let ch = Challenge {
            key: PublicKey::from_bytes(&key_b).unwrap(),
            nonce: nonce_b.try_into().unwrap(),
        };
        let proof = respond(host.static_secret(), &ch).unwrap();
        let reg = json!({
            "t": "register",
            "host_pub": B64.encode(host.public_key().to_bytes()),
            "proof": B64.encode(proof),
            "bot": false,
        });
        ws.send(Message::text(reg.to_string())).await.unwrap();
        let reply: Value = match timeout(Duration::from_secs(2), ws.next()).await {
            Ok(Some(Ok(Message::Text(text)))) => serde_json::from_str(text.as_str()).unwrap(),
            other => panic!("expected registered, got {other:?}"),
        };
        assert_eq!(reply["t"], "registered");
        let expected = host_id(&host.public_key());
        assert_eq!(reply["host"].as_str().unwrap(), expected);
        (ws, expected)
    }

    async fn post_hook(
        addr: SocketAddr,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> (u16, HashMap<String, String>, String) {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let mut req = format!(
            "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        let _ = stream.write_all(req.as_bytes()).await;
        if !body.is_empty() {
            let _ = stream.write_all(body).await;
        }
        let _ = stream.flush().await;

        let mut raw = Vec::new();
        let _ = stream.read_to_end(&mut raw).await;
        let text = String::from_utf8_lossy(&raw);
        let (head, body_part) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let mut lines = head.lines();
        let status: u16 = lines
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let mut hdrs = HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                hdrs.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
            }
        }
        (status, hdrs, body_part.to_owned())
    }

    #[tokio::test]
    async fn hook_hmac_verification_status_codes_and_route_mount() {
        // Test RFC 4231 Test Case 2 for HMAC-SHA256:
        // key = "Jefe", data = "what do ya want for nothing?"
        let mac = compute_hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex_encode(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        let state = AppState::new("local", 64).with_hook_max_body_bytes(256);
        let (addr, state) = spawn_with_state(state).await;

        let host = Identity::generate();
        let (mut host_ws, hid) = register_host(addr, &host).await;
        let secret = b"whsec_super_secret_key_for_testing";
        state.register_hook("tok-gh-1", &hid, secret.to_vec());

        // 1. Unknown token -> 404
        let (status, _, _) = post_hook(addr, "/hook/unknown-token", &[], b"{}").await;
        assert_eq!(status, 404, "unknown token must return 404");

        // 2. Payload exceeding max body limit -> 413
        let oversized = vec![b'a'; 300];
        let over_sig = format!(
            "sha256={}",
            hex_encode(&compute_hmac_sha256(secret, &oversized))
        );
        let (status, _, _) = post_hook(
            addr,
            "/hook/tok-gh-1",
            &[("X-Hub-Signature-256", &over_sig)],
            &oversized,
        )
        .await;
        assert_eq!(status, 413, "oversized payload must return 413");

        // 3. Missing signature -> 401
        let payload = br#"{"action":"opened","issue":{"title":"Fix bug"}}"#;
        let (status, _, _) = post_hook(addr, "/hook/tok-gh-1", &[], payload).await;
        assert_eq!(status, 401, "missing HMAC header must return 401");

        // 4. Invalid signature -> 401
        let (status, _, _) = post_hook(
            addr,
            "/hook/tok-gh-1",
            &[(
                "X-Hub-Signature-256",
                "sha256=0000000000000000000000000000000000000000000000000000000000000000",
            )],
            payload,
        )
        .await;
        assert_eq!(status, 401, "invalid HMAC signature must return 401");

        // 5. Valid GitHub HMAC signature + online Host -> forwards frame and returns 202
        let valid_sig = format!(
            "sha256={}",
            hex_encode(&compute_hmac_sha256(secret, payload))
        );
        let host_task = tokio::spawn(async move {
            let msg: Value = match timeout(Duration::from_secs(2), host_ws.next()).await {
                Ok(Some(Ok(Message::Text(text)))) => serde_json::from_str(text.as_str()).unwrap(),
                other => panic!("expected forwarded hook http frame, got {other:?}"),
            };
            assert_eq!(msg["t"], "http");
            assert_eq!(msg["method"], "POST");
            assert_eq!(msg["path"], "/hook/tok-gh-1");
            assert_eq!(msg["headers"]["x-github-event"], "issues");
            assert_eq!(msg["headers"]["x-lumzel-untrusted"], "true");
            let decoded = B64.decode(msg["body"].as_str().unwrap()).unwrap();
            assert_eq!(decoded, payload);

            let ack = json!({
                "t": "http_res",
                "id": msg["id"],
                "status": 202,
                "headers": {},
                "body": "",
            });
            host_ws.send(Message::text(ack.to_string())).await.unwrap();
            host_ws
        });

        let (status, _, _) = post_hook(
            addr,
            "/hook/tok-gh-1",
            &[
                ("Content-Type", "application/json"),
                ("X-GitHub-Event", "issues"),
                ("X-GitHub-Delivery", "deliv-1"),
                ("X-Hub-Signature-256", &valid_sig),
            ],
            payload,
        )
        .await;
        assert_eq!(status, 202, "valid HMAC with online host must return 202");
        let _host_ws = host_task.await.unwrap();
    }

    #[tokio::test]
    async fn hook_offline_host_returns_503_immediately_without_buffering() {
        let state = AppState::new("local", 64).with_password("relay-admin-secret");
        let (addr, state) = spawn_with_state(state).await;

        let host = Identity::generate();
        let hid = host_id(&host.public_key());
        let secret = b"linear_webhook_secret_12345";
        state.register_hook("tok-linear-1", &hid, secret.to_vec());

        // 1. Host is offline -> immediate 503 with Retry-After and zero pending requests.
        let payload = br#"{"action":"create","type":"Issue","data":{"title":"Crash"}}"#;
        let linear_sig = hex_encode(&compute_hmac_sha256(secret, payload));
        let start = std::time::Instant::now();
        let (status, hdrs, _) = post_hook(
            addr,
            "/hook/tok-linear-1",
            &[
                ("Content-Type", "application/json"),
                ("Linear-Event", "Issue"),
                ("Linear-Delivery", "lin-deliv-1"),
                ("Linear-Signature", &linear_sig),
            ],
            payload,
        )
        .await;
        assert_eq!(status, 503, "offline host must return 503");
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "offline 503 must return immediately without waiting"
        );
        assert!(
            hdrs.contains_key("retry-after"),
            "503 response should include Retry-After header"
        );
        assert_eq!(
            state.pending_http_count(),
            0,
            "relay must not buffer offline webhooks in memory"
        );

        // 2. Host comes online later (with relay password on /host) -> receives NO buffered webhook.
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut req = format!("ws://{addr}/host").into_client_request().unwrap();
        req.headers_mut().insert(
            "x-relay-password",
            HeaderValue::from_static("relay-admin-secret"),
        );
        let (mut ws, _) = tokio_tungstenite::client_async(req, tcp).await.unwrap();
        let ch_msg: Value = match timeout(Duration::from_secs(2), ws.next()).await {
            Ok(Some(Ok(Message::Text(text)))) => serde_json::from_str(text.as_str()).unwrap(),
            other => panic!("expected challenge, got {other:?}"),
        };
        let key_b = B64.decode(ch_msg["key"].as_str().unwrap()).unwrap();
        let nonce_b = B64.decode(ch_msg["nonce"].as_str().unwrap()).unwrap();
        let ch = Challenge {
            key: PublicKey::from_bytes(&key_b).unwrap(),
            nonce: nonce_b.try_into().unwrap(),
        };
        let proof = respond(host.static_secret(), &ch).unwrap();
        ws.send(Message::text(
            json!({
                "t": "register",
                "host_pub": B64.encode(host.public_key().to_bytes()),
                "proof": B64.encode(proof),
                "bot": false,
            })
            .to_string(),
        ))
        .await
        .unwrap();
        let reg_reply: Value = match timeout(Duration::from_secs(2), ws.next()).await {
            Ok(Some(Ok(Message::Text(text)))) => serde_json::from_str(text.as_str()).unwrap(),
            other => panic!("expected registered, got {other:?}"),
        };
        assert_eq!(reg_reply["t"], "registered");

        let buffered = timeout(Duration::from_millis(150), ws.next()).await;
        assert!(
            buffered.is_err(),
            "host must not receive any buffered webhook after reconnecting, got {buffered:?}"
        );

        // 3. Host disconnects -> subsequent generic webhook returns 503 with zero retention.
        drop(ws);
        tokio::time::sleep(Duration::from_millis(50)).await;

        let generic_payload = br#"{"event":"deploy.failed"}"#;
        let generic_sig = format!(
            "sha256={}",
            hex_encode(&compute_hmac_sha256(secret, generic_payload))
        );
        let (status, _, _) = post_hook(
            addr,
            "/hook/tok-linear-1",
            &[("X-Lumzel-Signature-256", &generic_sig)],
            generic_payload,
        )
        .await;
        assert_eq!(status, 503, "disconnected host must return 503");
        assert_eq!(state.pending_http_count(), 0);
    }

    fn sign_standard_webhook(
        raw_key: &[u8],
        webhook_id: &str,
        timestamp: i64,
        body: &[u8],
    ) -> String {
        let prefix = format!("{webhook_id}.{timestamp}.");
        let mut signed = Vec::with_capacity(prefix.len() + body.len());
        signed.extend_from_slice(prefix.as_bytes());
        signed.extend_from_slice(body);
        format!("v1,{}", B64.encode(compute_hmac_sha256(raw_key, &signed)))
    }

    fn now_unix_secs() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    }

    #[tokio::test]
    async fn hook_standard_webhooks_valid_whsec_forwards_headers() {
        let state = AppState::new("local", 64);
        let (addr, state) = spawn_with_state(state).await;

        let host = Identity::generate();
        let (mut host_ws, hid) = register_host(addr, &host).await;

        let raw_key = b"standard-webhook-raw-key-32bytes";
        let whsec_secret = format!("whsec_{}", B64.encode(raw_key));
        state.register_hook("tok-sw-1", &hid, whsec_secret.into_bytes());

        let payload = br#"{"type":"mcp.event","data":{"resource":"file:///a.rs"}}"#;
        let webhook_id = "msg_01JSTANDARDWEBHOOK";
        let ts = now_unix_secs();
        let ts_str = ts.to_string();
        let sig = sign_standard_webhook(raw_key, webhook_id, ts, payload);
        let expected_sig = sig.clone();

        let host_task = tokio::spawn(async move {
            let msg: Value = match timeout(Duration::from_secs(2), host_ws.next()).await {
                Ok(Some(Ok(Message::Text(text)))) => serde_json::from_str(text.as_str()).unwrap(),
                other => panic!("expected forwarded hook http frame, got {other:?}"),
            };
            assert_eq!(msg["t"], "http");
            assert_eq!(msg["path"], "/hook/tok-sw-1");
            assert_eq!(msg["headers"]["webhook-id"], webhook_id);
            assert_eq!(msg["headers"]["webhook-timestamp"], ts.to_string());
            assert_eq!(msg["headers"]["webhook-signature"], expected_sig);
            assert_eq!(msg["headers"]["x-mcp-subscription-id"], "sub_openai_42");
            assert_eq!(msg["headers"]["x-lumzel-untrusted"], "true");
            let decoded = B64.decode(msg["body"].as_str().unwrap()).unwrap();
            assert_eq!(decoded, payload);

            let ack = json!({
                "t": "http_res",
                "id": msg["id"],
                "status": 200,
                "headers": {},
                "body": "",
            });
            host_ws.send(Message::text(ack.to_string())).await.unwrap();
            host_ws
        });

        let (status, _, _) = post_hook(
            addr,
            "/hook/tok-sw-1",
            &[
                ("Content-Type", "application/json"),
                ("webhook-id", webhook_id),
                ("webhook-timestamp", &ts_str),
                ("webhook-signature", &sig),
                ("x-mcp-subscription-id", "sub_openai_42"),
            ],
            payload,
        )
        .await;
        assert_eq!(status, 202, "valid Standard Webhooks delivery must pass");
        let _host_ws = host_task.await.unwrap();
    }

    #[tokio::test]
    async fn hook_standard_webhooks_rotation_multiple_signatures_passes() {
        let state = AppState::new("local", 64);
        let (addr, state) = spawn_with_state(state).await;

        let host = Identity::generate();
        let (mut host_ws, hid) = register_host(addr, &host).await;

        let old_key = b"old-rotated-out-secret-key-bytes";
        let current_key = b"current-active-secret-key-bytes!";
        let whsec_no_pad = format!("whsec_{}", B64_NO_PAD.encode(current_key));
        state.register_hook("tok-sw-rot", &hid, whsec_no_pad.into_bytes());

        let payload = br#"{"event":"composio.trigger"}"#;
        let webhook_id = "msg_rot_1";
        let ts = now_unix_secs();
        let ts_str = ts.to_string();
        let old_sig = sign_standard_webhook(old_key, webhook_id, ts, payload);
        let valid_sig = sign_standard_webhook(current_key, webhook_id, ts, payload);
        let combined_sig = format!("{old_sig} {valid_sig}");

        let host_task = tokio::spawn(async move {
            let msg: Value = match timeout(Duration::from_secs(2), host_ws.next()).await {
                Ok(Some(Ok(Message::Text(text)))) => serde_json::from_str(text.as_str()).unwrap(),
                other => panic!("expected forwarded hook http frame, got {other:?}"),
            };
            let ack = json!({
                "t": "http_res",
                "id": msg["id"],
                "status": 202,
                "headers": {},
                "body": "",
            });
            host_ws.send(Message::text(ack.to_string())).await.unwrap();
            host_ws
        });

        let (status, _, _) = post_hook(
            addr,
            "/hook/tok-sw-rot",
            &[
                ("webhook-id", webhook_id),
                ("webhook-timestamp", &ts_str),
                ("webhook-signature", &combined_sig),
            ],
            payload,
        )
        .await;
        assert_eq!(
            status, 202,
            "space-separated rotated signatures containing a valid v1 must pass"
        );
        let _host_ws = host_task.await.unwrap();
    }

    #[tokio::test]
    async fn hook_standard_webhooks_invalid_signature_returns_401() {
        let state = AppState::new("local", 64);
        let (addr, state) = spawn_with_state(state).await;

        let host = Identity::generate();
        let (_host_ws, hid) = register_host(addr, &host).await;

        let raw_key = b"standard-webhook-secret-key-test";
        let whsec_secret = format!("whsec_{}", B64.encode(raw_key));
        state.register_hook("tok-sw-bad", &hid, whsec_secret.into_bytes());

        let payload = br#"{"event":"test"}"#;
        let webhook_id = "msg_bad_sig";
        let ts = now_unix_secs();
        let ts_str = ts.to_string();

        let wrong_sig = sign_standard_webhook(b"wrong-key", webhook_id, ts, payload);
        let (status, _, _) = post_hook(
            addr,
            "/hook/tok-sw-bad",
            &[
                ("webhook-id", webhook_id),
                ("webhook-timestamp", &ts_str),
                ("webhook-signature", &wrong_sig),
            ],
            payload,
        )
        .await;
        assert_eq!(
            status, 401,
            "wrong Standard Webhooks signature must return 401"
        );

        // Non-v1 version token must also be rejected even if the base64 digest matches.
        let valid_v1 = sign_standard_webhook(raw_key, webhook_id, ts, payload);
        let v2_sig = valid_v1.replacen("v1,", "v2,", 1);
        let (status, _, _) = post_hook(
            addr,
            "/hook/tok-sw-bad",
            &[
                ("webhook-id", webhook_id),
                ("webhook-timestamp", &ts_str),
                ("webhook-signature", &v2_sig),
            ],
            payload,
        )
        .await;
        assert_eq!(status, 401, "unsupported signature version must return 401");
    }

    #[tokio::test]
    async fn hook_standard_webhooks_expired_or_future_timestamp_returns_401() {
        let state = AppState::new("local", 64);
        let (addr, state) = spawn_with_state(state).await;

        let host = Identity::generate();
        let (_host_ws, hid) = register_host(addr, &host).await;

        let raw_key = b"standard-webhook-ts-secret-bytes";
        state.register_hook("tok-sw-ts", &hid, raw_key.to_vec());

        let payload = br#"{"event":"replay"}"#;
        let webhook_id = "msg_stale_ts";
        let now = now_unix_secs();

        // 1. Stale timestamp (> 300s old) -> 401
        let past_ts = now - 301;
        let past_ts_str = past_ts.to_string();
        let past_sig = sign_standard_webhook(raw_key, webhook_id, past_ts, payload);
        let (status, _, _) = post_hook(
            addr,
            "/hook/tok-sw-ts",
            &[
                ("webhook-id", webhook_id),
                ("webhook-timestamp", &past_ts_str),
                ("webhook-signature", &past_sig),
            ],
            payload,
        )
        .await;
        assert_eq!(status, 401, "timestamp older than 300s must return 401");

        // 2. Future timestamp (> 300s ahead) -> 401
        let future_ts = now + 301;
        let future_ts_str = future_ts.to_string();
        let future_sig = sign_standard_webhook(raw_key, webhook_id, future_ts, payload);
        let (status, _, _) = post_hook(
            addr,
            "/hook/tok-sw-ts",
            &[
                ("webhook-id", webhook_id),
                ("webhook-timestamp", &future_ts_str),
                ("webhook-signature", &future_sig),
            ],
            payload,
        )
        .await;
        assert_eq!(status, 401, "timestamp >300s in the future must return 401");

        // 3. Non-integer timestamp -> 401
        let (status, _, _) = post_hook(
            addr,
            "/hook/tok-sw-ts",
            &[
                ("webhook-id", webhook_id),
                ("webhook-timestamp", "not-a-timestamp"),
                ("webhook-signature", &past_sig),
            ],
            payload,
        )
        .await;
        assert_eq!(status, 401, "non-integer timestamp must return 401");

        // 4. Raw (non-whsec_) secret with current timestamp passes verify_hmac_sha256 directly
        let mut headers = HeaderMap::new();
        headers.insert("webhook-id", HeaderValue::from_static(webhook_id));
        headers.insert(
            "webhook-timestamp",
            HeaderValue::from_str(&now.to_string()).unwrap(),
        );
        let current_sig = sign_standard_webhook(raw_key, webhook_id, now, payload);
        headers.insert(
            "webhook-signature",
            HeaderValue::from_str(&current_sig).unwrap(),
        );
        assert!(verify_hmac_sha256(raw_key, payload, &headers));
    }

    async fn http_json_req(
        addr: SocketAddr,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
    ) -> (u16, Value) {
        let mut tcp = TcpStream::connect(addr).await.unwrap();
        let payload = body.unwrap_or(&[]);
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        );
        tcp.write_all(req.as_bytes()).await.unwrap();
        if !payload.is_empty() {
            tcp.write_all(payload).await.unwrap();
        }
        let mut raw = Vec::new();
        tcp.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8_lossy(&raw);
        let (head, body_str) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        let val = serde_json::from_str(body_str).unwrap_or(Value::Null);
        (status, val)
    }

    #[tokio::test]
    async fn host_hooks_sync_authenticates_registers_unregisters_and_prevents_hijack() {
        let state = AppState::new("node-sync", 16);
        let (addr, state) = spawn_with_state(state).await;
        let host_a = Identity::generate();
        let host_b = Identity::generate();

        // 1. Host A fetches challenge and syncs hook "ch-sync-1"
        let (st, ch_val) = http_json_req(addr, "GET", "/host/hooks/challenge", None).await;
        assert_eq!(st, 200);
        let ch_id = ch_val["challenge_id"].as_str().unwrap().to_owned();
        let key_b = B64.decode(ch_val["key"].as_str().unwrap()).unwrap();
        let nonce_b = B64.decode(ch_val["nonce"].as_str().unwrap()).unwrap();
        let ch = Challenge {
            key: PublicKey::from_bytes(&key_b).unwrap(),
            nonce: nonce_b.try_into().unwrap(),
        };
        let proof_a = respond(host_a.static_secret(), &ch).unwrap();
        let sync_body = json!({
            "challenge_id": ch_id,
            "host_pub": B64.encode(host_a.public_key().to_bytes()),
            "proof": B64.encode(proof_a),
            "hooks": [{ "token": "ch-sync-1", "secret": "whsec_secret_a" }],
        })
        .to_string();
        let (st, res) =
            http_json_req(addr, "POST", "/host/hooks/sync", Some(sync_body.as_bytes())).await;
        assert_eq!(st, 200);
        assert_eq!(res["registered"], 1);
        assert_eq!(res["unregistered"], 0);
        assert_eq!(
            state.lookup_hook("ch-sync-1").unwrap().host_id,
            host_id(&host_a.public_key())
        );

        // 2. Host B cannot hijack Host A's token
        let (st, ch_val2) = http_json_req(addr, "GET", "/host/hooks/challenge", None).await;
        assert_eq!(st, 200);
        let ch2 = Challenge {
            key: PublicKey::from_bytes(&B64.decode(ch_val2["key"].as_str().unwrap()).unwrap())
                .unwrap(),
            nonce: B64
                .decode(ch_val2["nonce"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
        };
        let proof_b = respond(host_b.static_secret(), &ch2).unwrap();
        let hijack_body = json!({
            "challenge_id": ch_val2["challenge_id"].as_str().unwrap(),
            "host_pub": B64.encode(host_b.public_key().to_bytes()),
            "proof": B64.encode(proof_b),
            "hooks": [{ "token": "ch-sync-1", "secret": "evil" }],
        })
        .to_string();
        let (st, res) = http_json_req(
            addr,
            "POST",
            "/host/hooks/sync",
            Some(hijack_body.as_bytes()),
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(res["registered"], 0);
        assert_eq!(
            state.lookup_hook("ch-sync-1").unwrap().host_id,
            host_id(&host_a.public_key())
        );

        // 3. Host A syncs empty list -> unregisters "ch-sync-1"
        let (st, ch_val3) = http_json_req(addr, "GET", "/host/hooks/challenge", None).await;
        assert_eq!(st, 200);
        let ch3 = Challenge {
            key: PublicKey::from_bytes(&B64.decode(ch_val3["key"].as_str().unwrap()).unwrap())
                .unwrap(),
            nonce: B64
                .decode(ch_val3["nonce"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
        };
        let proof_a3 = respond(host_a.static_secret(), &ch3).unwrap();
        let clear_body = json!({
            "challenge_id": ch_val3["challenge_id"].as_str().unwrap(),
            "host_pub": B64.encode(host_a.public_key().to_bytes()),
            "proof": B64.encode(proof_a3),
            "hooks": [],
        })
        .to_string();
        let (st, res) = http_json_req(
            addr,
            "POST",
            "/host/hooks/sync",
            Some(clear_body.as_bytes()),
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(res["unregistered"], 1);
        assert!(state.lookup_hook("ch-sync-1").is_none());
    }
}
