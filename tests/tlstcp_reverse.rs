use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use rcgen::{CertifiedKey, generate_simple_self_signed};
use stunnel::admin::{ClientReverseTracker, ReverseEntryState, ServerReverseTracker};
use stunnel::config::ReverseProxyConfig;
use stunnel::tlstcp;
use stunnel::tunnel::client::{ReverseTunnel, connect_tcp_tunnel, run_dialback_reverse_tunnels};
use stunnel::tunnel::server::{ReverseSessions, handle_standalone_tunnel};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct TestCerts {
    dir: PathBuf,
    cert: PathBuf,
    key: PathBuf,
}

impl TestCerts {
    fn generate() -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("stunnel-e2e-{}-{id}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        let CertifiedKey { cert, key_pair } =
            generate_simple_self_signed(vec!["stunnel".to_string()]).unwrap();
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        std::fs::write(&cert_path, cert.pem()).unwrap();
        std::fs::write(&key_path, key_pair.serialize_pem()).unwrap();

        Self {
            dir,
            cert: cert_path,
            key: key_path,
        }
    }
}

impl Drop for TestCerts {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

struct TestServer {
    _certs: TestCerts,
    connector: tlstcp::Connector,
    sessions: ReverseSessions<tlstcp::TlsWriteStream, tlstcp::TlsReadStream>,
    reverse_tracker: ServerReverseTracker,
    task: tokio::task::JoinHandle<()>,
}

impl TestServer {
    async fn start() -> Self {
        let certs = TestCerts::generate();
        let acceptor = tlstcp::server::new(&tlstcp::server::Config {
            addr: "127.0.0.1:0".parse().unwrap(),
            cert: certs.cert.clone(),
            priv_key: certs.key.clone(),
        })
        .await
        .unwrap();
        let server_addr = acceptor.local_addr().unwrap();
        let connector = tlstcp::client::new(&tlstcp::client::Config {
            server_addr,
            server_name: "stunnel".to_string(),
            cert: certs.cert.clone(),
            priv_key: certs.key.clone(),
        })
        .unwrap();

        let sessions = ReverseSessions::new();
        let reverse_tracker = ServerReverseTracker::new();

        let sessions_bg = sessions.clone();
        let tracker_bg = reverse_tracker.clone();
        let task = tokio::spawn(async move {
            while let Ok(accepting) = acceptor.accept().await {
                let sessions = sessions_bg.clone();
                let tracker = tracker_bg.clone();
                tokio::spawn(async move {
                    if let Ok(tun) = accepting.accept_tunnel().await {
                        let _ = handle_standalone_tunnel(tun, sessions, tracker).await;
                    }
                });
            }
        });

        Self {
            _certs: certs,
            connector,
            sessions,
            reverse_tracker,
            task,
        }
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn wait_for_bound(tracker: &ClientReverseTracker, expected: usize) -> Vec<SocketAddr> {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let snap = tracker.snapshot();
            if snap.entries.len() == expected
                && snap
                    .entries
                    .iter()
                    .all(|e| e.state == ReverseEntryState::Bound)
            {
                return snap
                    .entries
                    .into_iter()
                    .map(|e| e.bound_addr.unwrap().parse().unwrap())
                    .collect();
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("timed out waiting for reverse listeners to bind")
}

async fn wait_for_server_listeners(tracker: &ServerReverseTracker, expected: usize) {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if tracker.snapshot().listeners.len() == expected {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("timed out waiting for server reverse tracker state");
}

async fn wait_for_standby<S, R>(sessions: &ReverseSessions<S, R>, expected: usize) {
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
async fn tlstcp_reverse_proxy_multiple_listeners_concurrent_and_both_directions() {
    let server = TestServer::start().await;

    // Backend 1: client-speaks-first echo server.
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = echo_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let _ = stream.read_to_end(&mut buf).await;
                let _ = stream.write_all(b"echo:").await;
                let _ = stream.write_all(&buf).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    // Backend 2: server-speaks-first banner server (like SSH).
    let banner_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let banner_addr = banner_listener.local_addr().unwrap();
    let banner_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = banner_listener.accept().await {
            tokio::spawn(async move {
                let _ = stream.write_all(b"BANNER-1.0\n").await;
                let mut reply = [0u8; 4];
                if stream.read_exact(&mut reply).await.is_ok() {
                    let _ = stream.write_all(&reply).await;
                }
                let _ = stream.shutdown().await;
            });
        }
    });

    let entries = vec![
        ReverseProxyConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            target: echo_addr,
        },
        ReverseProxyConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            target: banner_addr,
        },
    ];
    let reverse_tunnels: Vec<ReverseTunnel> = entries
        .iter()
        .map(|e| ReverseTunnel {
            listen: e.listen,
            target: e.target,
        })
        .collect();
    let client_tracker = ClientReverseTracker::new(&entries);

    let connector = server.connector.clone();
    let tracker_clone = client_tracker.clone();
    let client_task = tokio::spawn(async move {
        let _ = run_dialback_reverse_tunnels(connector, &reverse_tunnels, &tracker_clone, 0).await;
    });

    let bound_addrs = wait_for_bound(&client_tracker, 2).await;
    wait_for_server_listeners(&server.reverse_tracker, 2).await;
    let (rev_echo, rev_banner) = (bound_addrs[0], bound_addrs[1]);

    // Run concurrent requests across both reverse listeners, including >64KB payload.
    let mut tasks = Vec::new();
    for i in 0..5usize {
        tasks.push(tokio::spawn(async move {
            let mut stream = TcpStream::connect(rev_echo).await.unwrap();
            let payload = vec![b'a' + (i as u8); 70_000 + i * 137];
            stream.write_all(&payload).await.unwrap();
            stream.shutdown().await.unwrap();

            let mut resp = Vec::new();
            stream.read_to_end(&mut resp).await.unwrap();
            assert_eq!(&resp[..5], b"echo:");
            assert_eq!(&resp[5..], payload.as_slice());
        }));
    }
    for i in 0..3u8 {
        tasks.push(tokio::spawn(async move {
            let mut stream = TcpStream::connect(rev_banner).await.unwrap();
            let mut banner = [0u8; 11];
            stream.read_exact(&mut banner).await.unwrap();
            assert_eq!(&banner, b"BANNER-1.0\n");

            let tag = [b'0' + i, b'x', b'y', b'z'];
            stream.write_all(&tag).await.unwrap();
            let mut echoed = [0u8; 4];
            stream.read_exact(&mut echoed).await.unwrap();
            assert_eq!(echoed, tag);
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    assert_eq!(server.sessions.pending_count(), 0);
    assert_eq!(server.sessions.standby_count(), 0);

    // Forward TCP proxy continues to work on the exact same tlstcp server.
    let (_bind, mut fwd_tun) = connect_tcp_tunnel(server.connector.clone(), &echo_addr.to_string())
        .await
        .unwrap();
    fwd_tun.write_all(b"forward").await.unwrap();
    fwd_tun.shutdown().await.unwrap();
    let mut fwd_resp = Vec::new();
    fwd_tun.read_to_end(&mut fwd_resp).await.unwrap();
    assert_eq!(&fwd_resp, b"echo:forward");

    client_task.abort();
    wait_for_server_listeners(&server.reverse_tracker, 0).await;
    echo_task.abort();
    banner_task.abort();
}

#[tokio::test]
async fn tlstcp_reverse_proxy_rejects_unreachable_target_immediately() {
    let server = TestServer::start().await;

    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = closed.local_addr().unwrap();
    drop(closed);

    let entries = vec![ReverseProxyConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        target: closed_addr,
    }];
    let reverse_tunnels = vec![ReverseTunnel {
        listen: entries[0].listen,
        target: entries[0].target,
    }];
    let client_tracker = ClientReverseTracker::new(&entries);

    let connector = server.connector.clone();
    let tracker_clone = client_tracker.clone();
    let client_task = tokio::spawn(async move {
        let _ = run_dialback_reverse_tunnels(connector, &reverse_tunnels, &tracker_clone, 0).await;
    });

    let rev_addr = wait_for_bound(&client_tracker, 1).await[0];
    let started = Instant::now();
    let mut ext = TcpStream::connect(rev_addr).await.unwrap();
    let mut buf = [0u8; 16];
    let read = ext.read(&mut buf).await;
    assert!(matches!(read, Ok(0) | Err(_)));
    // Default attach timeout is 10s; closing in <1s proves CTRL_OPEN_REJECT fast-fail.
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "expected fast reject, took {:?}",
        started.elapsed()
    );
    assert_eq!(server.sessions.pending_count(), 0);

    client_task.abort();
}

#[tokio::test]
async fn tlstcp_reverse_proxy_reconnect_rebinds_same_port() {
    let server = TestServer::start().await;

    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = backend.local_addr().unwrap();
    let backend_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = backend.accept().await {
            tokio::spawn(async move {
                let _ = stream.write_all(b"pong").await;
                let _ = stream.shutdown().await;
            });
        }
    });

    // Reserve an ephemeral port, release it, and register that exact port.
    let reserved = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen_addr = reserved.local_addr().unwrap();
    drop(reserved);

    let entries = vec![ReverseProxyConfig {
        listen: listen_addr,
        target: backend_addr,
    }];
    let reverse_tunnels = vec![ReverseTunnel {
        listen: listen_addr,
        target: backend_addr,
    }];
    let client_tracker = ClientReverseTracker::new(&entries);

    // First session.
    let c1 = {
        let connector = server.connector.clone();
        let tunnels = reverse_tunnels.clone();
        let tracker = client_tracker.clone();
        tokio::spawn(async move {
            let _ = run_dialback_reverse_tunnels(connector, &tunnels, &tracker, 0).await;
        })
    };
    assert_eq!(wait_for_bound(&client_tracker, 1).await[0], listen_addr);

    let mut ext = TcpStream::connect(listen_addr).await.unwrap();
    let mut resp = Vec::new();
    ext.read_to_end(&mut resp).await.unwrap();
    assert_eq!(&resp, b"pong");

    // Tear down first session and simulate reconnect.
    c1.abort();
    client_tracker.on_disconnected();
    wait_for_server_listeners(&server.reverse_tracker, 0).await;

    // Second session rebinds the same port cleanly.
    let c2 = {
        let connector = server.connector.clone();
        let tunnels = reverse_tunnels.clone();
        let tracker = client_tracker.clone();
        tokio::spawn(async move {
            let _ = run_dialback_reverse_tunnels(connector, &tunnels, &tracker, 0).await;
        })
    };
    assert_eq!(wait_for_bound(&client_tracker, 1).await[0], listen_addr);

    let mut ext = TcpStream::connect(listen_addr).await.unwrap();
    let mut resp = Vec::new();
    ext.read_to_end(&mut resp).await.unwrap();
    assert_eq!(&resp, b"pong");

    c2.abort();
    backend_task.abort();
}

#[tokio::test]
async fn tlstcp_reverse_pool_fast_path_replenish_and_slow_path_fallback() {
    let server = TestServer::start().await;

    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = echo_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let _ = stream.read_to_end(&mut buf).await;
                let _ = stream.write_all(b"pooled:").await;
                let _ = stream.write_all(&buf).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    let entries = vec![ReverseProxyConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        target: echo_addr,
    }];
    let reverse_tunnels = vec![ReverseTunnel {
        listen: entries[0].listen,
        target: entries[0].target,
    }];
    let client_tracker = ClientReverseTracker::new(&entries);

    let connector = server.connector.clone();
    let tracker_clone = client_tracker.clone();
    let client_task = tokio::spawn(async move {
        let _ = run_dialback_reverse_tunnels(connector, &reverse_tunnels, &tracker_clone, 2).await;
    });

    let rev_addr = wait_for_bound(&client_tracker, 1).await[0];
    wait_for_standby(&server.sessions, 2).await;

    // Burst 6 concurrent connections against a pool of 2: first 2 use the
    // pre-warmed standby pool, the rest seamlessly fall back to dial-back.
    let mut tasks = Vec::new();
    for i in 0..6usize {
        tasks.push(tokio::spawn(async move {
            let mut stream = TcpStream::connect(rev_addr).await.unwrap();
            let payload = vec![b'0' + (i as u8); 4096 + i * 513];
            stream.write_all(&payload).await.unwrap();
            stream.shutdown().await.unwrap();

            let mut resp = Vec::new();
            stream.read_to_end(&mut resp).await.unwrap();
            assert_eq!(&resp[..7], b"pooled:");
            assert_eq!(&resp[7..], payload.as_slice());
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }

    // Pool automatically replenishes back to 2 standby connections.
    wait_for_standby(&server.sessions, 2).await;
    assert_eq!(server.sessions.pending_count(), 0);

    client_task.abort();
    wait_for_standby(&server.sessions, 0).await;
    echo_task.abort();
}

#[tokio::test]
async fn tlstcp_reverse_pool_rejects_unreachable_target_and_replenishes() {
    let server = TestServer::start().await;

    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = closed.local_addr().unwrap();
    drop(closed);

    let entries = vec![ReverseProxyConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        target: closed_addr,
    }];
    let reverse_tunnels = vec![ReverseTunnel {
        listen: entries[0].listen,
        target: entries[0].target,
    }];
    let client_tracker = ClientReverseTracker::new(&entries);

    let connector = server.connector.clone();
    let tracker_clone = client_tracker.clone();
    let client_task = tokio::spawn(async move {
        let _ = run_dialback_reverse_tunnels(connector, &reverse_tunnels, &tracker_clone, 2).await;
    });

    let rev_addr = wait_for_bound(&client_tracker, 1).await[0];
    wait_for_standby(&server.sessions, 2).await;

    let started = Instant::now();
    let mut ext = TcpStream::connect(rev_addr).await.unwrap();
    let mut buf = [0u8; 16];
    let read = ext.read(&mut buf).await;
    assert!(matches!(read, Ok(0) | Err(_)));
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "expected fast CTRL_ERR reject, took {:?}",
        started.elapsed()
    );

    // Consumed standby slot is replenished back to 2.
    wait_for_standby(&server.sessions, 2).await;
    client_task.abort();
}

#[tokio::test]
async fn tlstcp_reverse_pool_control_disconnect_clears_idle_but_keeps_active() {
    let server = TestServer::start().await;

    // Streaming echo backend that keeps the connection open until peer closes.
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = echo_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let entries = vec![ReverseProxyConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        target: echo_addr,
    }];
    let reverse_tunnels = vec![ReverseTunnel {
        listen: entries[0].listen,
        target: entries[0].target,
    }];
    let client_tracker = ClientReverseTracker::new(&entries);

    let connector = server.connector.clone();
    let tracker_clone = client_tracker.clone();
    let client_task = tokio::spawn(async move {
        let _ = run_dialback_reverse_tunnels(connector, &reverse_tunnels, &tracker_clone, 3).await;
    });

    let rev_addr = wait_for_bound(&client_tracker, 1).await[0];
    wait_for_standby(&server.sessions, 3).await;

    // Claim one standby tunnel and keep the proxied connection open.
    let mut active = TcpStream::connect(rev_addr).await.unwrap();
    active.write_all(b"before-drop").await.unwrap();
    let mut buf = [0u8; 11];
    active.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"before-drop");

    // Pool refills back to 3 idle standbys while `active` stays open.
    wait_for_standby(&server.sessions, 3).await;

    // Kill the control session: all 3 idle standbys and the listener close,
    // while the already-active proxied stream continues relaying traffic.
    client_task.abort();
    wait_for_server_listeners(&server.reverse_tracker, 0).await;
    wait_for_standby(&server.sessions, 0).await;

    active.write_all(b"after-drop!").await.unwrap();
    active.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"after-drop!");

    drop(active);
    echo_task.abort();
}
