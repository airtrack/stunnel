use std::pin::Pin;

use tokio::io::{AsyncRead, AsyncWrite};

use crate::metrics::TransportConnectionGuard;

pub mod client;
pub mod server;

mod protocol;
mod transport;

pub use protocol::{AsyncReadDatagramExt, AsyncWriteDatagramExt};
pub(crate) use protocol::{
    CTRL_ACK, CTRL_ERR, CTRL_OPEN_REJECT, CTRL_OPEN_REVERSE, CTRL_PING, CTRL_PONG,
    CTRL_REGISTER_REVERSE, CTRL_REGISTER_REVERSE_END, CTRL_SESSION_READY, ControlReply,
    ControlTimeouts, ReverseToken, TYPE_CONTROL, TYPE_TCP_FWD, TYPE_TCP_REV, TYPE_TCP_REV_ATTACH,
    TYPE_TCP_REV_STANDBY, TYPE_UDP_FWD,
};
pub use transport::{AcceptTunnel, OpenTunnel};

/// Maximum pre-warmed standby reverse connections accepted per control session.
pub const MAX_REVERSE_POOL_SIZE: usize = 64;

pub struct Tunnel<S, R> {
    s: S,
    r: R,
    _guard: Option<TransportConnectionGuard>,
}

impl<S, R> Tunnel<S, R> {
    pub(crate) fn new(s: S, r: R) -> Self {
        Self { s, r, _guard: None }
    }

    pub(crate) fn with_guard(mut self, guard: TransportConnectionGuard) -> Self {
        self._guard = Some(guard);
        self
    }

    pub fn split(&mut self) -> (&mut S, &mut R) {
        (&mut self.s, &mut self.r)
    }
}

impl<S, R> AsyncRead for Tunnel<S, R>
where
    S: Unpin,
    R: AsyncRead + Unpin,
{
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.r).poll_read(cx, buf)
    }
}

impl<S, R> AsyncWrite for Tunnel<S, R>
where
    S: AsyncWrite + Unpin,
    R: Unpin,
{
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<Result<usize, std::io::Error>> {
        Pin::new(&mut self.s).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<Result<usize, std::io::Error>> {
        Pin::new(&mut self.s).poll_write_vectored(cx, bufs)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.s).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.s).poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        self.s.is_write_vectored()
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::time::Duration;

    use async_trait::async_trait;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf, duplex};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;
    use crate::admin::{ClientReverseTracker, ServerReverseTracker};
    use crate::tunnel::client::{ReverseTunnel, run_dialback_reverse_tunnels_with_timeouts};
    use crate::tunnel::server::{ReverseSessions, handle_standalone_tunnel_with_timeouts};

    type DuplexWrite = WriteHalf<DuplexStream>;
    type DuplexRead = ReadHalf<DuplexStream>;

    #[derive(Clone)]
    struct DuplexOpener {
        sessions: ReverseSessions<DuplexWrite, DuplexRead>,
        tracker: ServerReverseTracker,
        timeouts: ControlTimeouts,
    }

    impl DuplexOpener {
        fn new(timeouts: ControlTimeouts) -> Self {
            Self {
                sessions: ReverseSessions::new(),
                tracker: ServerReverseTracker::new(),
                timeouts,
            }
        }
    }

    #[async_trait]
    impl OpenTunnel for DuplexOpener {
        type S = DuplexWrite;
        type R = DuplexRead;

        async fn open_tunnel(&mut self) -> std::io::Result<Tunnel<Self::S, Self::R>> {
            let (client_io, server_io) = duplex(64 * 1024);
            let (cr, cw) = tokio::io::split(client_io);
            let (sr, sw) = tokio::io::split(server_io);

            let sessions = self.sessions.clone();
            let tracker = self.tracker.clone();
            let timeouts = self.timeouts;
            tokio::spawn(async move {
                let _ = handle_standalone_tunnel_with_timeouts(
                    Tunnel::new(sw, sr),
                    sessions,
                    tracker,
                    timeouts,
                )
                .await;
            });

            Ok(Tunnel::new(cw, cr))
        }
    }

    async fn wait_for_listeners(
        tracker: &ServerReverseTracker,
        expected: usize,
    ) -> Vec<SocketAddr> {
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let snap = tracker.snapshot();
                if snap.listeners.len() == expected {
                    return snap
                        .listeners
                        .into_iter()
                        .map(|entry| entry.bound_addr.parse().unwrap())
                        .collect();
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("timed out waiting for server reverse listeners")
    }

    async fn wait_for_standby(
        sessions: &ReverseSessions<DuplexWrite, DuplexRead>,
        expected: usize,
    ) {
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if sessions.standby_count() == expected {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("timed out waiting for standby pool count");
    }

    #[tokio::test]
    async fn dialback_keepalive_survives_idle_and_dead_peer_releases_port() {
        let timeouts = ControlTimeouts {
            ping_interval: Duration::from_millis(30),
            read_timeout: Duration::from_millis(120),
            io_timeout: Duration::from_millis(200),
            attach_timeout: Duration::from_millis(500),
            standby_retry_delay: Duration::from_millis(30),
        };
        let opener = DuplexOpener::new(timeouts);

        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let backend_task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = backend.accept().await {
                tokio::spawn(async move {
                    let _ = stream.write_all(b"alive").await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        let reverse_tunnels = vec![ReverseTunnel {
            listen: "127.0.0.1:0".parse().unwrap(),
            target: backend_addr,
        }];
        let client_opener = opener.clone();
        let client_task = tokio::spawn(async move {
            let tracker = ClientReverseTracker::disabled();
            let _ = run_dialback_reverse_tunnels_with_timeouts(
                client_opener,
                &reverse_tunnels,
                &tracker,
                0,
                timeouts,
            )
            .await;
        });

        let rev_addr = wait_for_listeners(&opener.tracker, 1).await[0];

        // Stay idle well past read_timeout (120ms): ping/pong keeps the session alive.
        tokio::time::sleep(Duration::from_millis(260)).await;
        let mut ext = TcpStream::connect(rev_addr).await.unwrap();
        let mut data = Vec::new();
        ext.read_to_end(&mut data).await.unwrap();
        assert_eq!(&data, b"alive");

        client_task.abort();
        wait_for_listeners(&opener.tracker, 0).await;

        // Open a silent control peer that registers a port and never sends pings.
        let mut silent_ctrl = opener.clone().open_tunnel().await.unwrap();
        silent_ctrl.write_u8(TYPE_CONTROL).await.unwrap();
        silent_ctrl
            .send_register_reverse("127.0.0.1:0", &backend_addr.to_string())
            .await
            .unwrap();
        let bound_addr: SocketAddr = match silent_ctrl.read_control_reply().await.unwrap() {
            ControlReply::Ok(addr) => addr.parse().unwrap(),
            ControlReply::Err(err) => panic!("unexpected error: {err}"),
        };
        silent_ctrl.send_register_reverse_end().await.unwrap();
        assert_eq!(silent_ctrl.read_u8().await.unwrap(), CTRL_SESSION_READY);
        let _session_token = silent_ctrl.read_reverse_token().await.unwrap();
        wait_for_listeners(&opener.tracker, 1).await;

        // Server times out the silent control session and releases the bound port.
        wait_for_listeners(&opener.tracker, 0).await;
        let rebound = TcpListener::bind(bound_addr).await;
        assert!(rebound.is_ok(), "server did not release {bound_addr}");

        backend_task.abort();
    }

    #[tokio::test]
    async fn dialback_attach_timeout_cleans_up_pending() {
        let timeouts = ControlTimeouts {
            ping_interval: Duration::from_millis(40),
            read_timeout: Duration::from_millis(500),
            io_timeout: Duration::from_millis(200),
            attach_timeout: Duration::from_millis(100),
            standby_retry_delay: Duration::from_millis(30),
        };
        let opener = DuplexOpener::new(timeouts);

        // Raw control peer: registers, reads CTRL_OPEN_REVERSE, never dials back.
        let mut ctrl = opener.clone().open_tunnel().await.unwrap();
        ctrl.write_u8(TYPE_CONTROL).await.unwrap();
        ctrl.send_register_reverse("127.0.0.1:0", "127.0.0.1:9")
            .await
            .unwrap();
        let bound_addr: SocketAddr = match ctrl.read_control_reply().await.unwrap() {
            ControlReply::Ok(addr) => addr.parse().unwrap(),
            ControlReply::Err(err) => panic!("unexpected error: {err}"),
        };
        ctrl.send_register_reverse_end().await.unwrap();
        assert_eq!(ctrl.read_u8().await.unwrap(), CTRL_SESSION_READY);
        let _session_token = ctrl.read_reverse_token().await.unwrap();

        let mut ext = TcpStream::connect(bound_addr).await.unwrap();

        assert_eq!(ctrl.read_u8().await.unwrap(), CTRL_OPEN_REVERSE);
        let _token = ctrl.read_reverse_token().await.unwrap();
        assert_eq!(ctrl.read_str8().await.unwrap(), "127.0.0.1:9");

        // External connection closes once attach_timeout expires, cleaning pending state.
        let mut buf = [0u8; 8];
        let read = tokio::time::timeout(Duration::from_secs(1), ext.read(&mut buf))
            .await
            .expect("external stream did not close on attach timeout");
        assert!(matches!(read, Ok(0) | Err(_)));
        assert_eq!(opener.sessions.pending_count(), 0);

        // Control connection itself remains healthy.
        ctrl.send_ping().await.unwrap();
        assert_eq!(ctrl.read_u8().await.unwrap(), CTRL_PONG);
    }

    #[tokio::test]
    async fn standby_keepalive_and_inflight_ping_on_activation() {
        let timeouts = ControlTimeouts {
            ping_interval: Duration::from_millis(25),
            read_timeout: Duration::from_millis(120),
            io_timeout: Duration::from_millis(200),
            attach_timeout: Duration::from_millis(500),
            standby_retry_delay: Duration::from_millis(30),
        };
        let opener = DuplexOpener::new(timeouts);

        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let backend_task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = backend.accept().await {
                tokio::spawn(async move {
                    let _ = stream.write_all(b"warm").await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        let reverse_tunnels = vec![ReverseTunnel {
            listen: "127.0.0.1:0".parse().unwrap(),
            target: backend_addr,
        }];
        let client_opener = opener.clone();
        let client_task = tokio::spawn(async move {
            let tracker = ClientReverseTracker::disabled();
            let _ = run_dialback_reverse_tunnels_with_timeouts(
                client_opener,
                &reverse_tunnels,
                &tracker,
                2,
                timeouts,
            )
            .await;
        });

        let rev_addr = wait_for_listeners(&opener.tracker, 1).await[0];
        wait_for_standby(&opener.sessions, 2).await;

        // Stay idle well past read_timeout (120ms): standby ping/pong keeps both alive.
        tokio::time::sleep(Duration::from_millis(260)).await;
        assert_eq!(opener.sessions.standby_count(), 2);

        let mut ext = TcpStream::connect(rev_addr).await.unwrap();
        let mut resp = Vec::new();
        ext.read_to_end(&mut resp).await.unwrap();
        assert_eq!(&resp, b"warm");

        client_task.abort();
        wait_for_standby(&opener.sessions, 0).await;
        wait_for_listeners(&opener.tracker, 0).await;

        // Exercise an in-flight CTRL_PING racing with activation: raw standby
        // sends CTRL_PING before CTRL_ACK after server writes TYPE_TCP_REV.
        let mut ctrl = opener.clone().open_tunnel().await.unwrap();
        ctrl.write_u8(TYPE_CONTROL).await.unwrap();
        ctrl.send_register_reverse("127.0.0.1:0", &backend_addr.to_string())
            .await
            .unwrap();
        let bound_addr: SocketAddr = match ctrl.read_control_reply().await.unwrap() {
            ControlReply::Ok(addr) => addr.parse().unwrap(),
            ControlReply::Err(err) => panic!("unexpected error: {err}"),
        };
        ctrl.send_register_reverse_end().await.unwrap();
        assert_eq!(ctrl.read_u8().await.unwrap(), CTRL_SESSION_READY);
        let session_token = ctrl.read_reverse_token().await.unwrap();

        let mut standby = opener.clone().open_tunnel().await.unwrap();
        standby.send_reverse_standby(session_token).await.unwrap();
        wait_for_standby(&opener.sessions, 1).await;

        let mut ext = TcpStream::connect(bound_addr).await.unwrap();
        assert_eq!(standby.read_u8().await.unwrap(), TYPE_TCP_REV);
        assert_eq!(standby.read_str8().await.unwrap(), backend_addr.to_string());

        standby.send_ping().await.unwrap();
        standby.send_standby_ack().await.unwrap();
        standby.write_all(b"after-ping").await.unwrap();
        standby.shutdown().await.unwrap();

        let mut out = Vec::new();
        ext.read_to_end(&mut out).await.unwrap();
        assert_eq!(&out, b"after-ping");

        backend_task.abort();
    }
}
