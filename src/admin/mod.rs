//! Read-only admin metadata, runtime status trackers, and HTTP server.
//!
//! Only enabled when `[admin] listen = "..."` is configured; when omitted, no
//! TCP listener is bound and disabled trackers perform no allocations or locks.
//! Exposes two read-only JSON endpoints:
//! - `GET /meta`: process role, version/build info, sanitized static config,
//!   and effective OTel status.
//! - `GET /status`: uptime, client QUIC connection state, lock-free active &
//!   cumulative metrics snapshot, and reverse proxy binding state.

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use chrono::{DateTime, SecondsFormat, Utc};
use serde::Serialize;

use crate::BuildInfo;
use crate::config::{
    ClientConfig, QuicBackend, ReverseProxyConfig, ServerConfig, ServerQuicConfig, TunnelType,
};
use crate::metrics::{ActiveConnectionsSnapshot, TotalsSnapshot};
use crate::quic::QuicConfig;
use crate::telemetry::OtelMeta;

mod http;

pub use http::start;

const SERVICE_NAME: &str = "stunnel";
const TLSTCP_REVERSE_NOTE: &str = "reverse_proxy is not active when tunnel_type is tlstcp";

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Client,
    Server,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct MetaResponse {
    pub service: &'static str,
    pub role: Role,
    pub version: String,
    pub build: BuildInfo,
    pub config: ConfigMeta,
    pub otel: OtelMeta,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum ConfigMeta {
    Client(ClientConfigMeta),
    Server(ServerConfigMeta),
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ClientConfigMeta {
    pub socks5_listen: SocketAddr,
    pub http_listen: SocketAddr,
    pub server_addr: SocketAddr,
    pub server_name: String,
    pub tunnel_type: TunnelType,
    pub quic: Option<QuicConfig>,
    pub reverse_proxy: Vec<ReverseProxyConfig>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ServerListenerMeta {
    pub transport: &'static str,
    pub protocol: &'static str,
    pub addr: SocketAddr,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ServerConfigMeta {
    pub listen: SocketAddr,
    pub listeners: Vec<ServerListenerMeta>,
    pub listen_note: String,
    pub quic: ServerQuicConfig,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct StatusResponse {
    pub role: Role,
    pub started_at: String,
    pub uptime_secs: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quic_connection: Option<QuicConnectionSnapshot>,
    pub active_connections: ActiveConnectionsSnapshot,
    pub totals: TotalsSnapshot,
    pub reverse_proxy: ReverseProxyStatus,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum QuicConnectionState {
    Connecting,
    Connected,
    Reconnecting,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct QuicConnectionSnapshot {
    pub transport: &'static str,
    pub state: QuicConnectionState,
    pub connected: bool,
    pub connection_id: Option<String>,
    pub connected_since: Option<String>,
    pub connected_duration_secs: Option<u64>,
    pub reconnect_count: u64,
    pub last_error: Option<String>,
    pub last_error_at: Option<String>,
}

enum QuicPhase {
    Connecting,
    Connected {
        id: String,
        since: Instant,
        since_utc: String,
    },
    Reconnecting,
}

struct QuicState {
    phase: QuicPhase,
    attempts: u64,
    reconnect_count: u64,
    last_error: Option<(String, String)>,
}

struct QuicConnectionInner {
    backend: QuicBackend,
    state: Mutex<QuicState>,
}

/// Tracks the client's long-lived QUIC connection lifecycle. Updated only on
/// connect/disconnect events, never on per-stream or per-packet paths.
#[derive(Clone, Default)]
pub struct QuicConnectionTracker {
    inner: Option<Arc<QuicConnectionInner>>,
}

impl QuicConnectionTracker {
    pub fn disabled() -> Self {
        Self { inner: None }
    }

    pub fn new(backend: QuicBackend) -> Self {
        Self {
            inner: Some(Arc::new(QuicConnectionInner {
                backend,
                state: Mutex::new(QuicState {
                    phase: QuicPhase::Connecting,
                    attempts: 0,
                    reconnect_count: 0,
                    last_error: None,
                }),
            })),
        }
    }

    pub fn begin_attempt(&self) {
        let Some(inner) = &self.inner else { return };
        let mut state = inner.state.lock().unwrap();
        if state.attempts > 0 {
            state.phase = QuicPhase::Reconnecting;
            state.reconnect_count += 1;
        }
        state.attempts += 1;
    }

    pub fn on_connected(&self, connection_id: impl fmt::Display) {
        let Some(inner) = &self.inner else { return };
        let phase = QuicPhase::Connected {
            id: connection_id.to_string(),
            since: Instant::now(),
            since_utc: format_utc(Utc::now()),
        };
        inner.state.lock().unwrap().phase = phase;
    }

    pub fn on_disconnected(&self, error: Option<String>) {
        let Some(inner) = &self.inner else { return };
        let last_error = error.map(|msg| (msg, format_utc(Utc::now())));
        let mut state = inner.state.lock().unwrap();
        state.phase = QuicPhase::Reconnecting;
        if last_error.is_some() {
            state.last_error = last_error;
        }
    }

    pub fn snapshot(&self) -> Option<QuicConnectionSnapshot> {
        let inner = self.inner.as_ref()?;
        let state = inner.state.lock().unwrap();
        let (conn_state, connection_id, connected_since, connected_duration_secs) =
            match &state.phase {
                QuicPhase::Connecting => (QuicConnectionState::Connecting, None, None, None),
                QuicPhase::Connected {
                    id,
                    since,
                    since_utc,
                } => (
                    QuicConnectionState::Connected,
                    Some(id.clone()),
                    Some(since_utc.clone()),
                    Some(since.elapsed().as_secs()),
                ),
                QuicPhase::Reconnecting => (QuicConnectionState::Reconnecting, None, None, None),
            };
        let (last_error, last_error_at) = state.last_error.clone().unzip();

        Some(QuicConnectionSnapshot {
            transport: inner.backend.as_str(),
            state: conn_state,
            connected: conn_state == QuicConnectionState::Connected,
            connection_id,
            connected_since,
            connected_duration_secs,
            reconnect_count: state.reconnect_count,
            last_error,
            last_error_at,
        })
    }
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ReverseEntryState {
    Pending,
    Bound,
    Failed,
    Unsupported,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ClientReverseEntry {
    pub listen: SocketAddr,
    pub target: SocketAddr,
    pub state: ReverseEntryState,
    pub bound_addr: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ClientReverseSnapshot {
    pub supported: bool,
    pub note: Option<&'static str>,
    pub entries: Vec<ClientReverseEntry>,
}

struct ClientReverseInner {
    supported: bool,
    entries: Mutex<Vec<ClientReverseEntry>>,
}

/// Tracks client-side reverse proxy registration outcomes per configured entry.
#[derive(Clone, Default)]
pub struct ClientReverseTracker {
    inner: Option<Arc<ClientReverseInner>>,
}

impl ClientReverseTracker {
    pub fn disabled() -> Self {
        Self { inner: None }
    }

    pub fn new(tunnel_type: TunnelType, entries: &[ReverseProxyConfig]) -> Self {
        let supported = tunnel_type.quic_backend().is_some();
        let initial_state = if supported {
            ReverseEntryState::Pending
        } else {
            ReverseEntryState::Unsupported
        };
        let entries = entries
            .iter()
            .map(|entry| ClientReverseEntry {
                listen: entry.listen,
                target: entry.target,
                state: initial_state,
                bound_addr: None,
                error: None,
            })
            .collect();

        Self {
            inner: Some(Arc::new(ClientReverseInner {
                supported,
                entries: Mutex::new(entries),
            })),
        }
    }

    pub fn set_bound(&self, index: usize, bound_addr: String) {
        let Some(inner) = &self.inner else {
            return;
        };
        let mut entries = inner.entries.lock().unwrap();
        if let Some(entry) = entries.get_mut(index) {
            entry.state = ReverseEntryState::Bound;
            entry.bound_addr = Some(bound_addr);
            entry.error = None;
        }
    }

    pub fn set_failed(&self, index: usize, reason: String) {
        let Some(inner) = &self.inner else {
            return;
        };
        let mut entries = inner.entries.lock().unwrap();
        if let Some(entry) = entries.get_mut(index) {
            entry.state = ReverseEntryState::Failed;
            entry.bound_addr = None;
            entry.error = Some(reason);
        }
    }

    /// Clears active bindings when the QUIC connection drops while keeping any
    /// failed entry's last error visible until the next attempt updates it.
    pub fn on_disconnected(&self) {
        let Some(inner) = &self.inner else {
            return;
        };
        if !inner.supported {
            return;
        }
        let mut entries = inner.entries.lock().unwrap();
        for entry in entries.iter_mut() {
            if entry.state == ReverseEntryState::Bound {
                entry.state = ReverseEntryState::Pending;
                entry.bound_addr = None;
            }
        }
    }

    pub fn snapshot(&self) -> ClientReverseSnapshot {
        let Some(inner) = &self.inner else {
            return ClientReverseSnapshot {
                supported: true,
                note: None,
                entries: Vec::new(),
            };
        };
        let entries = inner.entries.lock().unwrap().clone();
        ClientReverseSnapshot {
            supported: inner.supported,
            note: (!inner.supported).then_some(TLSTCP_REVERSE_NOTE),
            entries,
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ServerReverseEntry {
    pub listen: String,
    pub bound_addr: String,
    pub target: String,
    pub bound_at: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ServerReverseSnapshot {
    pub listeners: Vec<ServerReverseEntry>,
}

struct ServerReverseInner {
    next_id: AtomicU64,
    listeners: Mutex<HashMap<u64, ServerReverseEntry>>,
}

/// Tracks reverse proxy listeners currently bound and held by active control
/// tunnels on the server. Each registration returns a [`ServerReverseGuard`]
/// that removes the exact entry when the control tunnel ends.
#[derive(Clone, Default)]
pub struct ServerReverseTracker {
    inner: Option<Arc<ServerReverseInner>>,
}

impl ServerReverseTracker {
    pub fn disabled() -> Self {
        Self { inner: None }
    }

    pub fn new() -> Self {
        Self {
            inner: Some(Arc::new(ServerReverseInner {
                next_id: AtomicU64::new(0),
                listeners: Mutex::new(HashMap::new()),
            })),
        }
    }

    pub fn register(
        &self,
        listen: String,
        bound_addr: String,
        target: String,
    ) -> ServerReverseGuard {
        let Some(inner) = &self.inner else {
            return ServerReverseGuard { entry: None };
        };
        let id = inner.next_id.fetch_add(1, Ordering::Relaxed);
        let entry = ServerReverseEntry {
            listen,
            bound_addr,
            target,
            bound_at: format_utc(Utc::now()),
        };
        inner.listeners.lock().unwrap().insert(id, entry);
        ServerReverseGuard {
            entry: Some((id, inner.clone())),
        }
    }

    pub fn snapshot(&self) -> ServerReverseSnapshot {
        let Some(inner) = &self.inner else {
            return ServerReverseSnapshot {
                listeners: Vec::new(),
            };
        };
        let mut listeners: Vec<(u64, ServerReverseEntry)> = inner
            .listeners
            .lock()
            .unwrap()
            .iter()
            .map(|(id, entry)| (*id, entry.clone()))
            .collect();
        listeners.sort_by(|(id_a, a), (id_b, b)| {
            a.bound_addr.cmp(&b.bound_addr).then_with(|| id_a.cmp(id_b))
        });
        ServerReverseSnapshot {
            listeners: listeners.into_iter().map(|(_, entry)| entry).collect(),
        }
    }
}

pub struct ServerReverseGuard {
    entry: Option<(u64, Arc<ServerReverseInner>)>,
}

impl Drop for ServerReverseGuard {
    fn drop(&mut self) {
        if let Some((id, inner)) = self.entry.take() {
            inner
                .listeners
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&id);
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum ReverseProxyStatus {
    Client(ClientReverseSnapshot),
    Server(ServerReverseSnapshot),
}

#[derive(Clone)]
enum LiveState {
    Client {
        quic: QuicConnectionTracker,
        reverse: ClientReverseTracker,
    },
    Server {
        reverse: ServerReverseTracker,
    },
}

/// Shared read-only state served by the admin HTTP server.
#[derive(Clone)]
pub struct AdminState {
    meta: Arc<MetaResponse>,
    started_at: Instant,
    started_at_utc: String,
    live: LiveState,
}

impl AdminState {
    pub fn client(
        config: &ClientConfig,
        version: String,
        build: BuildInfo,
        otel: OtelMeta,
        quic: QuicConnectionTracker,
        reverse: ClientReverseTracker,
    ) -> Self {
        let quic_meta = config.tunnel_type.quic_backend().map(|_| config.quic);
        let meta = MetaResponse {
            service: SERVICE_NAME,
            role: Role::Client,
            version,
            build,
            config: ConfigMeta::Client(ClientConfigMeta {
                socks5_listen: config.socks5_listen,
                http_listen: config.http_listen,
                server_addr: config.server_addr,
                server_name: config.server_name.clone(),
                tunnel_type: config.tunnel_type,
                quic: quic_meta,
                reverse_proxy: config.reverse_proxy.clone(),
            }),
            otel,
        };

        Self {
            meta: Arc::new(meta),
            started_at: Instant::now(),
            started_at_utc: format_utc(Utc::now()),
            live: LiveState::Client { quic, reverse },
        }
    }

    pub fn server(
        config: &ServerConfig,
        version: String,
        build: BuildInfo,
        otel: OtelMeta,
        reverse: ServerReverseTracker,
    ) -> Self {
        let quic_transport = config.quic.server_type.as_str();
        let meta = MetaResponse {
            service: SERVICE_NAME,
            role: Role::Server,
            version,
            build,
            config: ConfigMeta::Server(ServerConfigMeta {
                listen: config.listen,
                listeners: vec![
                    ServerListenerMeta {
                        transport: "tlstcp",
                        protocol: "tcp",
                        addr: config.listen,
                    },
                    ServerListenerMeta {
                        transport: quic_transport,
                        protocol: "udp",
                        addr: config.listen,
                    },
                ],
                listen_note: format!(
                    "tlstcp (TCP) and {quic_transport} (UDP) listen simultaneously on {}",
                    config.listen
                ),
                quic: config.quic,
            }),
            otel,
        };

        Self {
            meta: Arc::new(meta),
            started_at: Instant::now(),
            started_at_utc: format_utc(Utc::now()),
            live: LiveState::Server { reverse },
        }
    }

    pub fn meta(&self) -> &MetaResponse {
        &self.meta
    }

    pub fn status(&self) -> StatusResponse {
        let metrics = crate::metrics::snapshot();
        let (role, quic_connection, reverse_proxy) = match &self.live {
            LiveState::Client { quic, reverse } => (
                Role::Client,
                quic.snapshot(),
                ReverseProxyStatus::Client(reverse.snapshot()),
            ),
            LiveState::Server { reverse } => (
                Role::Server,
                None,
                ReverseProxyStatus::Server(reverse.snapshot()),
            ),
        };

        StatusResponse {
            role,
            started_at: self.started_at_utc.clone(),
            uptime_secs: self.started_at.elapsed().as_secs(),
            quic_connection,
            active_connections: metrics.active_connections,
            totals: metrics.totals,
            reverse_proxy,
        }
    }
}

fn format_utc(time: DateTime<Utc>) -> String {
    time.to_rfc3339_opts(SecondsFormat::Secs, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quic_tracker_lifecycle_tracks_reconnects_and_last_error() {
        assert!(QuicConnectionTracker::disabled().snapshot().is_none());

        let tracker = QuicConnectionTracker::new(QuicBackend::S2nQuic);
        let s0 = tracker.snapshot().unwrap();
        assert_eq!(s0.state, QuicConnectionState::Connecting);
        assert!(!s0.connected);
        assert_eq!(s0.reconnect_count, 0);
        assert_eq!(s0.last_error, None);

        // First attempt fails.
        tracker.begin_attempt();
        tracker.on_disconnected(Some("handshake timeout".into()));
        let s1 = tracker.snapshot().unwrap();
        assert_eq!(s1.state, QuicConnectionState::Reconnecting);
        assert_eq!(s1.reconnect_count, 0);
        assert_eq!(s1.last_error.as_deref(), Some("handshake timeout"));
        assert!(s1.last_error_at.is_some());

        // Second attempt connects.
        tracker.begin_attempt();
        tracker.on_connected("conn-1");
        let s2 = tracker.snapshot().unwrap();
        assert_eq!(s2.state, QuicConnectionState::Connected);
        assert!(s2.connected);
        assert_eq!(s2.connection_id.as_deref(), Some("conn-1"));
        assert!(s2.connected_since.is_some());
        assert!(s2.connected_duration_secs.is_some());
        assert_eq!(s2.reconnect_count, 1);
        assert_eq!(s2.last_error.as_deref(), Some("handshake timeout"));

        // Disconnect clears connected_since and updates last_error.
        tracker.on_disconnected(Some("connection reset".into()));
        let s3 = tracker.snapshot().unwrap();
        assert_eq!(s3.state, QuicConnectionState::Reconnecting);
        assert!(!s3.connected);
        assert_eq!(s3.connection_id, None);
        assert_eq!(s3.connected_duration_secs, None);
        assert_eq!(s3.last_error.as_deref(), Some("connection reset"));
    }

    #[test]
    fn client_reverse_tracker_handles_tlstcp_and_quic_states() {
        let entries = vec![
            ReverseProxyConfig {
                listen: "0.0.0.0:8081".parse().unwrap(),
                target: "127.0.0.1:3000".parse().unwrap(),
            },
            ReverseProxyConfig {
                listen: "0.0.0.0:8082".parse().unwrap(),
                target: "127.0.0.1:22".parse().unwrap(),
            },
        ];

        let tlstcp = ClientReverseTracker::new(TunnelType::TlsTcp, &entries).snapshot();
        assert!(!tlstcp.supported);
        assert!(tlstcp.note.is_some());
        assert!(
            tlstcp
                .entries
                .iter()
                .all(|e| e.state == ReverseEntryState::Unsupported)
        );

        let quic = ClientReverseTracker::new(TunnelType::S2nQuic, &entries);
        quic.set_bound(0, "0.0.0.0:8081".into());
        quic.set_failed(1, "address in use".into());

        let snap = quic.snapshot();
        assert!(snap.supported);
        assert_eq!(snap.note, None);
        assert_eq!(snap.entries[0].state, ReverseEntryState::Bound);
        assert_eq!(snap.entries[0].bound_addr.as_deref(), Some("0.0.0.0:8081"));
        assert_eq!(snap.entries[1].state, ReverseEntryState::Failed);
        assert_eq!(snap.entries[1].error.as_deref(), Some("address in use"));

        // Disconnect clears bound entries back to pending but preserves failed error.
        quic.on_disconnected();
        let snap = quic.snapshot();
        assert_eq!(snap.entries[0].state, ReverseEntryState::Pending);
        assert_eq!(snap.entries[0].bound_addr, None);
        assert_eq!(snap.entries[1].state, ReverseEntryState::Failed);
        assert_eq!(snap.entries[1].error.as_deref(), Some("address in use"));
    }

    #[test]
    fn server_reverse_tracker_removes_exact_guard_on_drop() {
        let tracker = ServerReverseTracker::new();
        let g1 = tracker.register(
            "0.0.0.0:8082".into(),
            "0.0.0.0:8082".into(),
            "127.0.0.1:22".into(),
        );
        let g2 = tracker.register(
            "0.0.0.0:8081".into(),
            "0.0.0.0:8081".into(),
            "127.0.0.1:3000".into(),
        );

        let snap = tracker.snapshot();
        assert_eq!(snap.listeners.len(), 2);
        assert_eq!(snap.listeners[0].bound_addr, "0.0.0.0:8081");
        assert_eq!(snap.listeners[1].bound_addr, "0.0.0.0:8082");

        drop(g1);
        let snap = tracker.snapshot();
        assert_eq!(snap.listeners.len(), 1);
        assert_eq!(snap.listeners[0].bound_addr, "0.0.0.0:8081");

        drop(g2);
        assert!(tracker.snapshot().listeners.is_empty());
    }
}
