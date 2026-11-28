//! The metric names this crate records, plus the metadata the telemetry setup
//! installs and a lock-free atomic snapshot for the optional admin `/status`
//! endpoint.
//!
//! Each recording helper updates both the crate's atomic counters and the
//! `metrics` facade macros so OTel exports and `/status` snapshots observe the
//! exact same counts with no locks and no global recorder required when OTel is
//! disabled.
//!
//! [`describe_metrics`] and [`histogram_bounds`] are called once by
//! [`Telemetry::init`](crate::telemetry::Telemetry::init) at startup, before
//! anything is recorded: a recorder cannot restate a metric's description or
//! its buckets after its first use.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use metrics::{Gauge, Unit, describe_counter, describe_gauge, describe_histogram};
use serde::Serialize;

/// Client connections served by the HTTP and SOCKS5 listeners, by `protocol`
/// (`http`, `socks5`). Counted when the connection ends, whichever way it ends:
/// a proxied connection is more often cut than closed, so an outcome label
/// would say more about the client than about the tunnel.
pub const PROXY_CONNECTIONS: &str = "stunnel.proxy.connections";
/// Time from accepting a client connection to it ending, by `protocol`.
pub const PROXY_CONNECTION_DURATION: &str = "stunnel.proxy.connection.duration";
/// Client connections currently being served, by `protocol`.
pub const PROXY_ACTIVE_CONNECTIONS: &str = "stunnel.proxy.active_connections";
/// UDP datagrams relayed, by `direction` (`up` is client to target, `down` is
/// target to client), counted by both ends as each datagram is forwarded.
pub const UDP_PACKETS: &str = "stunnel.udp.packets";
/// UDP payload bytes relayed, by `direction`, counted as each datagram is
/// forwarded. Unlike a TCP relay, a datagram is accounted for when it moves, so
/// a flow that ends abruptly loses nothing.
pub const UDP_BYTES: &str = "stunnel.udp.bytes";
/// Transport connection attempts, by `transport` (`tlstcp`, `quic`,
/// `s2n-quic`) and `outcome`: `ok` when the connection came up, `error` when the
/// connect or the handshake failed.
pub const TRANSPORT_CONNECTIONS: &str = "stunnel.transport.connections";
/// Transport connections currently up, by `transport`.
pub const TRANSPORT_ACTIVE_CONNECTIONS: &str = "stunnel.transport.active_connections";
/// How long an established transport connection lived, by `transport`.
pub const TRANSPORT_CONNECTION_DURATION: &str = "stunnel.transport.connection.duration";
/// Reverse proxy registrations by `outcome`: requested by the client, bound by
/// the server.
pub const REVERSE_REGISTRATIONS: &str = "stunnel.reverse.registrations";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyProtocol {
    Http,
    Socks5,
}

impl ProxyProtocol {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Socks5 => "socks5",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    TlsTcp,
    Quinn,
    S2nQuic,
}

impl Transport {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TlsTcp => "tlstcp",
            Self::Quinn => "quic",
            Self::S2nQuic => "s2n-quic",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpDirection {
    Up,
    Down,
}

impl UdpDirection {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Up => "up",
            Self::Down => "down",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub struct ProxyCounts {
    pub http: u64,
    pub socks5: u64,
    pub total: u64,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub struct TransportCounts {
    pub tlstcp: u64,
    pub quic: u64,
    #[serde(rename = "s2n-quic")]
    pub s2n_quic: u64,
    pub total: u64,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub struct ActiveConnectionsSnapshot {
    pub proxy: ProxyCounts,
    pub transport: TransportCounts,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub struct UdpTotals {
    pub up_packets: u64,
    pub up_bytes: u64,
    pub down_packets: u64,
    pub down_bytes: u64,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub struct OutcomeCounts {
    pub ok: u64,
    pub error: u64,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub struct TransportHandshakes {
    pub tlstcp: OutcomeCounts,
    pub quic: OutcomeCounts,
    #[serde(rename = "s2n-quic")]
    pub s2n_quic: OutcomeCounts,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub struct TotalsSnapshot {
    pub proxy_connections: ProxyCounts,
    pub udp: UdpTotals,
    pub transport_handshakes: TransportHandshakes,
    pub reverse_registrations: OutcomeCounts,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub struct MetricsSnapshot {
    pub active_connections: ActiveConnectionsSnapshot,
    pub totals: TotalsSnapshot,
}

struct AtomicOutcome {
    ok: AtomicU64,
    error: AtomicU64,
}

impl AtomicOutcome {
    const fn new() -> Self {
        Self {
            ok: AtomicU64::new(0),
            error: AtomicU64::new(0),
        }
    }

    #[inline]
    fn record(&self, ok: bool) {
        let counter = if ok { &self.ok } else { &self.error };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    fn snapshot(&self) -> OutcomeCounts {
        OutcomeCounts {
            ok: self.ok.load(Ordering::Relaxed),
            error: self.error.load(Ordering::Relaxed),
        }
    }
}

struct Counters {
    active_proxy: [AtomicU64; 2],
    total_proxy: [AtomicU64; 2],
    active_transport: [AtomicU64; 3],
    udp_packets: [AtomicU64; 2],
    udp_bytes: [AtomicU64; 2],
    handshakes: [AtomicOutcome; 3],
    reverse_registrations: AtomicOutcome,
}

impl Counters {
    const fn new() -> Self {
        Self {
            active_proxy: [const { AtomicU64::new(0) }; 2],
            total_proxy: [const { AtomicU64::new(0) }; 2],
            active_transport: [const { AtomicU64::new(0) }; 3],
            udp_packets: [const { AtomicU64::new(0) }; 2],
            udp_bytes: [const { AtomicU64::new(0) }; 2],
            handshakes: [const { AtomicOutcome::new() }; 3],
            reverse_registrations: AtomicOutcome::new(),
        }
    }

    fn snapshot(&self) -> MetricsSnapshot {
        fn proxy_counts(pair: &[AtomicU64; 2]) -> ProxyCounts {
            let http = pair[ProxyProtocol::Http as usize].load(Ordering::Relaxed);
            let socks5 = pair[ProxyProtocol::Socks5 as usize].load(Ordering::Relaxed);
            ProxyCounts {
                http,
                socks5,
                total: http + socks5,
            }
        }

        let tlstcp = self.active_transport[Transport::TlsTcp as usize].load(Ordering::Relaxed);
        let quic = self.active_transport[Transport::Quinn as usize].load(Ordering::Relaxed);
        let s2n_quic = self.active_transport[Transport::S2nQuic as usize].load(Ordering::Relaxed);

        MetricsSnapshot {
            active_connections: ActiveConnectionsSnapshot {
                proxy: proxy_counts(&self.active_proxy),
                transport: TransportCounts {
                    tlstcp,
                    quic,
                    s2n_quic,
                    total: tlstcp + quic + s2n_quic,
                },
            },
            totals: TotalsSnapshot {
                proxy_connections: proxy_counts(&self.total_proxy),
                udp: UdpTotals {
                    up_packets: self.udp_packets[UdpDirection::Up as usize].load(Ordering::Relaxed),
                    up_bytes: self.udp_bytes[UdpDirection::Up as usize].load(Ordering::Relaxed),
                    down_packets: self.udp_packets[UdpDirection::Down as usize]
                        .load(Ordering::Relaxed),
                    down_bytes: self.udp_bytes[UdpDirection::Down as usize].load(Ordering::Relaxed),
                },
                transport_handshakes: TransportHandshakes {
                    tlstcp: self.handshakes[Transport::TlsTcp as usize].snapshot(),
                    quic: self.handshakes[Transport::Quinn as usize].snapshot(),
                    s2n_quic: self.handshakes[Transport::S2nQuic as usize].snapshot(),
                },
                reverse_registrations: self.reverse_registrations.snapshot(),
            },
        }
    }

    fn track_proxy(&'static self, protocol: ProxyProtocol) -> ProxyConnectionGuard {
        let label = protocol.as_str();
        self.active_proxy[protocol as usize].fetch_add(1, Ordering::Relaxed);
        let active = metrics::gauge!(PROXY_ACTIVE_CONNECTIONS, "protocol" => label);
        active.increment(1.0);
        ProxyConnectionGuard {
            counters: self,
            protocol,
            active,
            started: Instant::now(),
        }
    }

    fn track_transport(&'static self, transport: Transport) -> TransportConnectionGuard {
        let label = transport.as_str();
        self.active_transport[transport as usize].fetch_add(1, Ordering::Relaxed);
        self.handshakes[transport as usize].record(true);
        let active = metrics::gauge!(TRANSPORT_ACTIVE_CONNECTIONS, "transport" => label);
        active.increment(1.0);
        metrics::counter!(TRANSPORT_CONNECTIONS, "transport" => label, "outcome" => "ok")
            .increment(1);
        TransportConnectionGuard {
            counters: self,
            transport,
            active,
            started: Instant::now(),
        }
    }

    fn record_transport_error(&self, transport: Transport) {
        let label = transport.as_str();
        self.handshakes[transport as usize].record(false);
        metrics::counter!(
            TRANSPORT_CONNECTIONS,
            "transport" => label,
            "outcome" => "error",
        )
        .increment(1);
    }

    #[inline]
    fn record_udp(&self, direction: UdpDirection, bytes: usize) {
        let label = direction.as_str();
        let bytes = bytes as u64;
        self.udp_packets[direction as usize].fetch_add(1, Ordering::Relaxed);
        self.udp_bytes[direction as usize].fetch_add(bytes, Ordering::Relaxed);
        metrics::counter!(UDP_PACKETS, "direction" => label).increment(1);
        metrics::counter!(UDP_BYTES, "direction" => label).increment(bytes);
    }

    fn record_reverse(&self, ok: bool) {
        let outcome = if ok { "ok" } else { "error" };
        self.reverse_registrations.record(ok);
        metrics::counter!(REVERSE_REGISTRATIONS, "outcome" => outcome).increment(1);
    }
}

static COUNTERS: Counters = Counters::new();

/// Tracks an active client proxy connection until dropped, then records its
/// completion counter and duration.
pub struct ProxyConnectionGuard {
    counters: &'static Counters,
    protocol: ProxyProtocol,
    active: Gauge,
    started: Instant,
}

impl Drop for ProxyConnectionGuard {
    fn drop(&mut self) {
        let label = self.protocol.as_str();
        self.counters.active_proxy[self.protocol as usize].fetch_sub(1, Ordering::Relaxed);
        self.active.decrement(1.0);
        self.counters.total_proxy[self.protocol as usize].fetch_add(1, Ordering::Relaxed);
        metrics::counter!(PROXY_CONNECTIONS, "protocol" => label).increment(1);
        metrics::histogram!(PROXY_CONNECTION_DURATION, "protocol" => label)
            .record(self.started.elapsed().as_secs_f64());
    }
}

/// Tracks an established transport connection until dropped, then decrements
/// the active gauge and records its duration.
pub struct TransportConnectionGuard {
    counters: &'static Counters,
    transport: Transport,
    active: Gauge,
    started: Instant,
}

impl Drop for TransportConnectionGuard {
    fn drop(&mut self) {
        let label = self.transport.as_str();
        self.counters.active_transport[self.transport as usize].fetch_sub(1, Ordering::Relaxed);
        self.active.decrement(1.0);
        metrics::histogram!(TRANSPORT_CONNECTION_DURATION, "transport" => label)
            .record(self.started.elapsed().as_secs_f64());
    }
}

pub fn track_proxy_connection(protocol: ProxyProtocol) -> ProxyConnectionGuard {
    COUNTERS.track_proxy(protocol)
}

pub fn track_transport_connection(transport: Transport) -> TransportConnectionGuard {
    COUNTERS.track_transport(transport)
}

pub fn record_transport_error(transport: Transport) {
    COUNTERS.record_transport_error(transport);
}

#[inline]
pub fn record_udp_datagram(direction: UdpDirection, bytes: usize) {
    COUNTERS.record_udp(direction, bytes);
}

pub fn record_reverse_registration(ok: bool) {
    COUNTERS.record_reverse(ok);
}

/// Returns a lock-free snapshot of the current process counters and active gauges.
pub fn snapshot() -> MetricsSnapshot {
    COUNTERS.snapshot()
}

/// Histogram bucket boundaries per metric, in the recorder's terms. A proxied
/// or transport connection can live for hours while a Grafana bucket is a
/// minute wide, which is why the boundaries are generous. Installed once, by
/// [`Telemetry::init`](crate::telemetry::Telemetry::init): a recorder cannot
/// restate buckets after a metric's first use.
pub fn histogram_bounds() -> Vec<(&'static str, Vec<f64>)> {
    let seconds = vec![
        0.1, 0.5, 1.0, 5.0, 15.0, 60.0, 300.0, 900.0, 3600.0, 21600.0,
    ];

    vec![
        (PROXY_CONNECTION_DURATION, seconds.clone()),
        (TRANSPORT_CONNECTION_DURATION, seconds),
    ]
}

/// Describe every metric this crate records. Must run before the first
/// recording: the recorder stores descriptions per name and never restates
/// them, so a metric described late exports without one.
pub fn describe_metrics() {
    describe_counter!(
        PROXY_CONNECTIONS,
        Unit::Count,
        "Client connections served by the proxy listeners, by protocol"
    );
    describe_histogram!(
        PROXY_CONNECTION_DURATION,
        Unit::Seconds,
        "Wall-clock duration of one client connection on a proxy listener"
    );
    describe_gauge!(
        PROXY_ACTIVE_CONNECTIONS,
        Unit::Count,
        "Client connections currently being served, by protocol"
    );
    describe_counter!(
        UDP_PACKETS,
        Unit::Count,
        "UDP datagrams relayed, by direction, counted as they are forwarded"
    );
    describe_counter!(
        UDP_BYTES,
        Unit::Bytes,
        "UDP payload bytes relayed, by direction, counted as they are forwarded"
    );
    describe_counter!(
        TRANSPORT_CONNECTIONS,
        Unit::Count,
        "Transport connection attempts, ok when the connection was established"
    );
    describe_gauge!(
        TRANSPORT_ACTIVE_CONNECTIONS,
        Unit::Count,
        "Transport connections currently up"
    );
    describe_histogram!(
        TRANSPORT_CONNECTION_DURATION,
        Unit::Seconds,
        "Wall-clock duration of one established transport connection"
    );
    describe_counter!(
        REVERSE_REGISTRATIONS,
        Unit::Count,
        "Reverse proxy registrations, requested by the client or bound by the server"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_described_metric_has_a_name_a_backend_can_read() {
        // The names are the contract with the collector and with the dashboard
        // SQL; a typo here would silently create a second series. No name
        // carries a `_total` suffix either: the exporter adds the aggregation,
        // not the name.
        let mut names = [
            PROXY_CONNECTIONS,
            PROXY_CONNECTION_DURATION,
            PROXY_ACTIVE_CONNECTIONS,
            UDP_PACKETS,
            UDP_BYTES,
            TRANSPORT_CONNECTIONS,
            TRANSPORT_ACTIVE_CONNECTIONS,
            TRANSPORT_CONNECTION_DURATION,
            REVERSE_REGISTRATIONS,
        ]
        .to_vec();
        let count = names.len();

        for name in names.iter() {
            assert!(name.starts_with("stunnel."), "{name}");
            assert!(!name.ends_with("_total"), "{name}");
        }

        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), count, "two metrics share a name");
    }

    #[test]
    fn histogram_bounds_cover_every_histogram() {
        let bounded: Vec<&str> = histogram_bounds().into_iter().map(|(n, _)| n).collect();
        for name in [PROXY_CONNECTION_DURATION, TRANSPORT_CONNECTION_DURATION] {
            assert!(bounded.contains(&name), "no bounds for {name}");
        }
        // Ascending, or the recorder's bucketing is meaningless.
        for (name, bounds) in histogram_bounds() {
            assert!(bounds.windows(2).all(|w| w[0] < w[1]), "{name}");
        }
    }

    #[test]
    fn guards_and_helpers_update_snapshot() {
        static TEST_COUNTERS: Counters = Counters::new();

        {
            let _http = TEST_COUNTERS.track_proxy(ProxyProtocol::Http);
            let _socks = TEST_COUNTERS.track_proxy(ProxyProtocol::Socks5);
            let _quic = TEST_COUNTERS.track_transport(Transport::S2nQuic);
            TEST_COUNTERS.record_transport_error(Transport::Quinn);
            TEST_COUNTERS.record_udp(UdpDirection::Up, 128);
            TEST_COUNTERS.record_udp(UdpDirection::Down, 256);
            TEST_COUNTERS.record_reverse(true);
            TEST_COUNTERS.record_reverse(false);

            let during = TEST_COUNTERS.snapshot();
            assert_eq!(during.active_connections.proxy.http, 1);
            assert_eq!(during.active_connections.proxy.socks5, 1);
            assert_eq!(during.active_connections.proxy.total, 2);
            assert_eq!(during.active_connections.transport.s2n_quic, 1);
            assert_eq!(during.active_connections.transport.total, 1);
        }

        let after = TEST_COUNTERS.snapshot();
        assert_eq!(after.active_connections.proxy.total, 0);
        assert_eq!(after.active_connections.transport.total, 0);
        assert_eq!(after.totals.proxy_connections.http, 1);
        assert_eq!(after.totals.proxy_connections.socks5, 1);
        assert_eq!(after.totals.proxy_connections.total, 2);
        assert_eq!(after.totals.udp.up_packets, 1);
        assert_eq!(after.totals.udp.up_bytes, 128);
        assert_eq!(after.totals.udp.down_packets, 1);
        assert_eq!(after.totals.udp.down_bytes, 256);
        assert_eq!(after.totals.transport_handshakes.s2n_quic.ok, 1);
        assert_eq!(after.totals.transport_handshakes.quic.error, 1);
        assert_eq!(after.totals.reverse_registrations.ok, 1);
        assert_eq!(after.totals.reverse_registrations.error, 1);
    }
}
