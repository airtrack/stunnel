use std::future::Future;
use std::time::Duration;

use tokio::time::{Instant, Interval, MissedTickBehavior};

mod client;
mod server;
mod sessions;

pub use client::run_dialback_reverse_tunnels;
pub(super) use server::{handle_attach, handle_standby, run_control};
pub use sessions::ReverseSessions;

#[derive(Debug, Clone, Copy)]
pub(super) struct ControlTimeouts {
    pub ping_interval: Duration,
    pub read_timeout: Duration,
    pub io_timeout: Duration,
    pub attach_timeout: Duration,
    pub standby_retry_delay: Duration,
}

impl Default for ControlTimeouts {
    fn default() -> Self {
        Self {
            ping_interval: Duration::from_secs(15),
            read_timeout: Duration::from_secs(45),
            io_timeout: Duration::from_secs(10),
            attach_timeout: Duration::from_secs(10),
            standby_retry_delay: Duration::from_secs(1),
        }
    }
}

impl ControlTimeouts {
    async fn io<F, T>(self, fut: F) -> std::io::Result<T>
    where
        F: Future<Output = std::io::Result<T>>,
    {
        timeout_io(self.io_timeout, "control i/o timed out", fut).await
    }

    fn ping_interval(self) -> Interval {
        let mut interval =
            tokio::time::interval_at(Instant::now() + self.ping_interval, self.ping_interval);
        interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
        interval
    }
}

async fn timeout_io<F, T>(
    duration: Duration,
    message: impl Into<String>,
    fut: F,
) -> std::io::Result<T>
where
    F: Future<Output = std::io::Result<T>>,
{
    tokio::time::timeout(duration, fut)
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, message.into()))?
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::time::Duration;

    use async_trait::async_trait;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf, duplex};
    use tokio::net::{TcpListener, TcpStream};

    use crate::admin::{ClientReverseTracker, ServerReverseTracker};
    use crate::tunnel::{
        OpenTunnel, Tunnel,
        client::ReverseTunnel,
        protocol::{
            CTRL_OPEN_REVERSE, CTRL_PONG, ControlReply, ReverseToken, TYPE_CONTROL, TYPE_TCP_REV,
        },
        server::handle_standalone_tunnel_with_timeouts,
    };

    use super::{ControlTimeouts, ReverseSessions, client};

    type DuplexWrite = WriteHalf<DuplexStream>;
    type DuplexRead = ReadHalf<DuplexStream>;
    type DuplexTunnel = Tunnel<DuplexWrite, DuplexRead>;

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

    async fn wait_until<T>(desc: &str, mut f: impl FnMut() -> Option<T>) -> T {
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Some(value) = f() {
                    return value;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {desc}"))
    }

    async fn wait_for_listeners(
        tracker: &ServerReverseTracker,
        expected: usize,
    ) -> Vec<SocketAddr> {
        wait_until("server reverse listeners", || {
            let snap = tracker.snapshot();
            (snap.listeners.len() == expected).then(|| {
                snap.listeners
                    .into_iter()
                    .map(|entry| entry.bound_addr.parse().unwrap())
                    .collect()
            })
        })
        .await
    }

    async fn wait_for_standby(
        sessions: &ReverseSessions<DuplexWrite, DuplexRead>,
        expected: usize,
    ) {
        wait_until("standby pool count", || {
            (sessions.standby_count() == expected).then_some(())
        })
        .await;
    }

    async fn open_raw_control(
        opener: &DuplexOpener,
        target: &str,
    ) -> (DuplexTunnel, SocketAddr, ReverseToken) {
        let mut ctrl = opener.clone().open_tunnel().await.unwrap();
        ctrl.write_u8(TYPE_CONTROL).await.unwrap();
        ctrl.send_register_reverse("127.0.0.1:0", target)
            .await
            .unwrap();
        let bound_addr: SocketAddr = match ctrl.read_control_reply().await.unwrap() {
            ControlReply::Ok(addr) => addr.parse().unwrap(),
            ControlReply::Err(err) => panic!("unexpected error: {err}"),
        };
        ctrl.send_register_reverse_end().await.unwrap();
        let session_token = ctrl.read_session_ready().await.unwrap();
        (ctrl, bound_addr, session_token)
    }

    async fn start_reply_backend(
        reply: &'static [u8],
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let _ = stream.write_all(reply).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        (addr, task)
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
        let (backend_addr, backend_task) = start_reply_backend(b"alive").await;

        let reverse_tunnels = vec![ReverseTunnel {
            listen: "127.0.0.1:0".parse().unwrap(),
            target: backend_addr,
        }];
        let client_opener = opener.clone();
        let client_task = tokio::spawn(async move {
            let tracker = ClientReverseTracker::disabled();
            let _ = client::run_dialback_reverse_tunnels_with_timeouts(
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
        let (_silent_ctrl, bound_addr, _session_token) =
            open_raw_control(&opener, &backend_addr.to_string()).await;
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
        let (mut ctrl, bound_addr, _session_token) = open_raw_control(&opener, "127.0.0.1:9").await;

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
        let (backend_addr, backend_task) = start_reply_backend(b"warm").await;

        let reverse_tunnels = vec![ReverseTunnel {
            listen: "127.0.0.1:0".parse().unwrap(),
            target: backend_addr,
        }];
        let client_opener = opener.clone();
        let client_task = tokio::spawn(async move {
            let tracker = ClientReverseTracker::disabled();
            let _ = client::run_dialback_reverse_tunnels_with_timeouts(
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
        let (_ctrl, bound_addr, session_token) =
            open_raw_control(&opener, &backend_addr.to_string()).await;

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
