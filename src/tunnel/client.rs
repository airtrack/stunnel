use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use log::{error, info};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy_bidirectional};
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::time::{Instant, MissedTickBehavior};

use crate::admin::ClientReverseTracker;
use crate::metrics::record_reverse_registration;
use crate::tlstcp::MAX_REVERSE_POOL_SIZE;
use crate::tunnel::{
    AcceptTunnel, CTRL_OPEN_REVERSE, CTRL_PONG, CTRL_SESSION_READY, ControlReply, ControlTimeouts,
    OpenTunnel, ReverseToken, TYPE_CONTROL, TYPE_TCP_FWD, TYPE_TCP_REV, TYPE_UDP_FWD, Tunnel,
};

const MAX_PENDING_REJECTS: usize = 64;

#[derive(Clone)]
pub struct ReverseTunnel {
    pub listen: SocketAddr,
    pub target: SocketAddr,
}

pub async fn connect_tcp_tunnel<O>(
    mut opener: O,
    target: &str,
) -> std::io::Result<(SocketAddr, Tunnel<O::S, O::R>)>
where
    O: OpenTunnel,
{
    let mut tun = opener.open_tunnel().await?;

    tun.write_u8(TYPE_TCP_FWD).await?;
    tun.write_str8(target).await?;

    let bind = tun.read_str8().await?;
    let bind = bind.parse::<SocketAddr>().map_err(|error| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("invalid bind addr: {error}"),
        )
    })?;

    Ok((bind, tun))
}

pub async fn connect_udp_tunnel<O>(mut opener: O) -> std::io::Result<Tunnel<O::S, O::R>>
where
    O: OpenTunnel,
{
    let mut tun = opener.open_tunnel().await?;

    tun.write_u8(TYPE_UDP_FWD).await?;

    // server responds with its udp socket bind addr, not used by the caller
    tun.read_str8().await?;

    Ok(tun)
}

// Runs the reverse side of one multiplexed connection: registers the
// configured listeners and handles server-initiated reverse tunnels.
pub async fn run_reverse_tunnels<O, A>(
    opener: O,
    acceptor: A,
    reverse_tunnels: &[ReverseTunnel],
    tracker: &ClientReverseTracker,
) -> std::io::Result<()>
where
    O: OpenTunnel,
    A: AcceptTunnel,
{
    let control = run_control_tunnel(opener, reverse_tunnels, tracker);
    let reverse = accept_reverse_tunnels(acceptor);

    futures::try_join!(control, reverse).map(|_| ())
}

// Registers the reverse proxies on the server over the control tunnel, then
// holds the control tunnel open until the connection dies.
async fn run_control_tunnel<O>(
    mut opener: O,
    reverse_tunnels: &[ReverseTunnel],
    tracker: &ClientReverseTracker,
) -> std::io::Result<()>
where
    O: OpenTunnel,
{
    if reverse_tunnels.is_empty() {
        return std::future::pending().await;
    }

    let mut tun = opener.open_tunnel().await?;

    tun.write_u8(TYPE_CONTROL).await?;
    register_reverse_tunnels(&mut tun, reverse_tunnels, tracker).await?;
    tun.send_register_reverse_end().await?;

    let mut buf = [0u8; 64];
    loop {
        let n = tun.read(&mut buf).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "control tunnel closed",
            ));
        }
    }
}

async fn register_reverse_tunnels<S, R>(
    tun: &mut Tunnel<S, R>,
    reverse_tunnels: &[ReverseTunnel],
    tracker: &ClientReverseTracker,
) -> std::io::Result<()>
where
    S: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    for (index, rp) in reverse_tunnels.iter().enumerate() {
        // retry a few times: after a reconnect the previous connection's
        // listeners may still hold the port on the server
        let mut registered = false;
        for attempt in 0..5 {
            tun.send_register_reverse(&rp.listen.to_string(), &rp.target.to_string())
                .await?;
            match tun.read_control_reply().await? {
                ControlReply::Ok(bind) => {
                    info!(
                        "reverse proxy {} -> {}: bound on server {bind}",
                        rp.listen, rp.target
                    );
                    record_reverse_registration(true);
                    tracker.set_bound(index, bind);
                    registered = true;
                    break;
                }
                ControlReply::Err(reason) => {
                    error!(
                        "register reverse proxy {} -> {} failed (attempt {}): {reason}",
                        rp.listen,
                        rp.target,
                        attempt + 1
                    );
                    record_reverse_registration(false);
                    tracker.set_failed(index, reason);
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                }
            }
        }
        if !registered {
            return Err(std::io::Error::other(format!(
                "register reverse proxy {} failed",
                rp.listen
            )));
        }
    }
    Ok(())
}

// Accepts server-initiated tunnels and handles them as reverse tunnels.
async fn accept_reverse_tunnels<A>(mut acceptor: A) -> std::io::Result<()>
where
    A: AcceptTunnel,
{
    loop {
        let mut tun = acceptor.accept_tunnel().await?;

        tokio::spawn(async move {
            handle_reverse_tunnel(&mut tun)
                .await
                .inspect_err(|error| {
                    error!("reverse tunnel error: {error}");
                })
                .ok();
        });
    }
}

// Handles a reverse tunnel opened by the server: the server sends the
// client-side target to connect to, the client connects and responds with its
// bind addr, then data is copied bidirectionally.
pub async fn handle_reverse_tunnel<S, R>(tun: &mut Tunnel<S, R>) -> std::io::Result<()>
where
    S: AsyncWrite + Send + Unpin,
    R: AsyncRead + Send + Unpin,
{
    if tun.read_u8().await? != TYPE_TCP_REV {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "expected reverse tunnel",
        ));
    }

    let target = tun.read_str8().await?;
    let mut stream = TcpStream::connect(&target).await?;

    tun.response(stream.local_addr()?).await?;

    copy_bidirectional(tun, &mut stream).await?;
    Ok(())
}

// Runs one reverse control session on a standalone transport (tlstcp): opens
// a control tunnel, registers every reverse proxy, then stays in a single loop
// handling keepalive pings, standby pool replenishment, slow-path open
// requests, and fast-fail rejections.
pub async fn run_dialback_reverse_tunnels<O>(
    opener: O,
    reverse_tunnels: &[ReverseTunnel],
    tracker: &ClientReverseTracker,
    pool_size: usize,
) -> std::io::Result<()>
where
    O: OpenTunnel,
{
    run_dialback_reverse_tunnels_with_timeouts(
        opener,
        reverse_tunnels,
        tracker,
        pool_size,
        ControlTimeouts::default(),
    )
    .await
}

pub(crate) async fn run_dialback_reverse_tunnels_with_timeouts<O>(
    mut opener: O,
    reverse_tunnels: &[ReverseTunnel],
    tracker: &ClientReverseTracker,
    pool_size: usize,
    timeouts: ControlTimeouts,
) -> std::io::Result<()>
where
    O: OpenTunnel,
{
    if reverse_tunnels.is_empty() {
        return std::future::pending().await;
    }

    let mut tun = io_timeout(timeouts.attach_timeout, opener.open_tunnel()).await?;

    let session_token = tokio::time::timeout(timeouts.read_timeout, async {
        tun.write_u8(TYPE_CONTROL).await?;
        register_reverse_tunnels(&mut tun, reverse_tunnels, tracker).await?;
        tun.send_register_reverse_end().await?;

        match tun.read_u8().await? {
            CTRL_SESSION_READY => tun.read_reverse_token().await,
            typ => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("expected session ready message, got {typ}"),
            )),
        }
    })
    .await
    .map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "reverse registration timed out",
        )
    })??;

    let pool_size = pool_size.min(MAX_REVERSE_POOL_SIZE);
    let standby_slots = (pool_size > 0).then(|| Arc::new(Semaphore::new(pool_size)));
    // Dropping `_shutdown_tx` when this session ends cancels all idle standby
    // tasks without disturbing already-claimed active connections.
    let (_shutdown_tx, shutdown_rx) = watch::channel(());

    let (reject_tx, mut reject_rx) = mpsc::channel::<ReverseToken>(MAX_PENDING_REJECTS);
    let mut ping = tokio::time::interval_at(
        Instant::now() + timeouts.ping_interval,
        timeouts.ping_interval,
    );
    ping.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut read_deadline = Instant::now() + timeouts.read_timeout;

    loop {
        tokio::select! {
            // Single-byte opcode read keeps this branch cancel-safe against
            // ping ticks, rejection sends, and standby slot refills.
            op = tun.read_u8() => {
                match op? {
                    CTRL_PONG => {
                        read_deadline = Instant::now() + timeouts.read_timeout;
                    }
                    CTRL_OPEN_REVERSE => {
                        let token = io_timeout(timeouts.io_timeout, tun.read_reverse_token()).await?;
                        let target = io_timeout(timeouts.io_timeout, tun.read_str8()).await?;
                        read_deadline = Instant::now() + timeouts.read_timeout;

                        let opener = opener.clone();
                        let reject_tx = reject_tx.clone();
                        let attach_timeout = timeouts.attach_timeout;
                        tokio::spawn(async move {
                            handle_dialback_reverse_tunnel(
                                opener,
                                token,
                                target,
                                reject_tx,
                                attach_timeout,
                            )
                            .await
                            .inspect_err(|error| {
                                error!("reverse tunnel error: {error}");
                            })
                            .ok();
                        });
                    }
                    typ => {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!("unknown control message: {typ}"),
                        ));
                    }
                }
            }
            permit = acquire_standby_slot(&standby_slots) => {
                let opener = opener.clone();
                let shutdown_rx = shutdown_rx.clone();
                tokio::spawn(async move {
                    run_standby_tunnel(opener, session_token, permit, shutdown_rx, timeouts)
                        .await
                        .inspect_err(|error| {
                            error!("standby reverse tunnel error: {error}");
                        })
                        .ok();
                });
            }
            _ = ping.tick() => {
                io_timeout(timeouts.io_timeout, tun.send_ping()).await?;
            }
            Some(token) = reject_rx.recv() => {
                io_timeout(timeouts.io_timeout, tun.send_open_reject(token)).await?;
            }
            _ = tokio::time::sleep_until(read_deadline) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "control tunnel keepalive timed out",
                ));
            }
        }
    }
}

async fn acquire_standby_slot(slots: &Option<Arc<Semaphore>>) -> OwnedSemaphorePermit {
    match slots {
        Some(slots) => slots.clone().acquire_owned().await.unwrap(),
        None => std::future::pending().await,
    }
}

async fn run_standby_tunnel<O>(
    mut opener: O,
    session_token: ReverseToken,
    permit: OwnedSemaphorePermit,
    mut shutdown_rx: watch::Receiver<()>,
    timeouts: ControlTimeouts,
) -> std::io::Result<()>
where
    O: OpenTunnel,
{
    let started = Instant::now();

    let setup = tokio::select! {
        _ = shutdown_rx.changed() => return Ok(()),
        res = tokio::time::timeout(timeouts.attach_timeout, async {
            let mut tun = opener.open_tunnel().await?;
            tun.send_reverse_standby(session_token).await?;
            Ok::<_, std::io::Error>(tun)
        }) => res,
    };

    let mut tun = match setup {
        Ok(Ok(tun)) => tun,
        Ok(Err(error)) => {
            wait_standby_backoff(&mut shutdown_rx, started, timeouts.standby_retry_delay).await;
            return Err(error);
        }
        Err(_) => {
            wait_standby_backoff(&mut shutdown_rx, started, timeouts.standby_retry_delay).await;
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "standby reverse tunnel connect timed out",
            ));
        }
    };

    let mut ping = tokio::time::interval_at(
        Instant::now() + timeouts.ping_interval,
        timeouts.ping_interval,
    );
    ping.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut read_deadline = Instant::now() + timeouts.read_timeout;

    let target = loop {
        tokio::select! {
            _ = shutdown_rx.changed() => return Ok(()),
            op = tun.read_u8() => {
                match op {
                    Ok(CTRL_PONG) => {
                        read_deadline = Instant::now() + timeouts.read_timeout;
                    }
                    Ok(TYPE_TCP_REV) => {
                        let target = io_timeout(timeouts.io_timeout, tun.read_str8()).await?;
                        break target;
                    }
                    Ok(typ) => {
                        wait_standby_backoff(&mut shutdown_rx, started, timeouts.standby_retry_delay).await;
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!("unexpected standby message: {typ}"),
                        ));
                    }
                    Err(error) => {
                        wait_standby_backoff(&mut shutdown_rx, started, timeouts.standby_retry_delay).await;
                        return Err(error);
                    }
                }
            }
            _ = ping.tick() => {
                if let Err(error) = io_timeout(timeouts.io_timeout, tun.send_ping()).await {
                    wait_standby_backoff(&mut shutdown_rx, started, timeouts.standby_retry_delay).await;
                    return Err(error);
                }
            }
            _ = tokio::time::sleep_until(read_deadline) => {
                wait_standby_backoff(&mut shutdown_rx, started, timeouts.standby_retry_delay).await;
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "standby reverse tunnel keepalive timed out",
                ));
            }
        }
    };

    // Release the standby slot before serving the active stream so the control
    // loop immediately warms a replacement in parallel.
    drop(permit);

    let mut local =
        match tokio::time::timeout(timeouts.attach_timeout, TcpStream::connect(&target)).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(error)) => {
                let _ = io_timeout(timeouts.io_timeout, tun.send_standby_err()).await;
                return Err(error);
            }
            Err(_) => {
                let _ = io_timeout(timeouts.io_timeout, tun.send_standby_err()).await;
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("connect reverse target {target} timed out"),
                ));
            }
        };
    let _ = local.set_nodelay(true);

    io_timeout(timeouts.io_timeout, tun.send_standby_ack()).await?;
    copy_bidirectional(&mut tun, &mut local).await?;
    Ok(())
}

async fn wait_standby_backoff(
    shutdown_rx: &mut watch::Receiver<()>,
    started: Instant,
    retry_delay: Duration,
) {
    let Some(remaining) = retry_delay.checked_sub(started.elapsed()) else {
        return;
    };
    if remaining.is_zero() {
        return;
    }
    tokio::select! {
        _ = shutdown_rx.changed() => {}
        _ = tokio::time::sleep(remaining) => {}
    }
}

async fn handle_dialback_reverse_tunnel<O>(
    mut opener: O,
    token: ReverseToken,
    target: String,
    reject_tx: mpsc::Sender<ReverseToken>,
    attach_timeout: Duration,
) -> std::io::Result<()>
where
    O: OpenTunnel,
{
    let deadline = Instant::now() + attach_timeout;

    let setup = tokio::time::timeout_at(deadline, async {
        let local = TcpStream::connect(&target).await?;
        let _ = local.set_nodelay(true);

        let mut tun = opener.open_tunnel().await?;
        tun.send_reverse_attach(token).await?;
        Ok::<_, std::io::Error>((local, tun))
    })
    .await
    .map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("reverse tunnel attach to {target} timed out"),
        )
    });

    let (mut local, mut tun) = match setup {
        Ok(Ok(pair)) => pair,
        Ok(Err(error)) | Err(error) => {
            let _ = reject_tx.try_send(token);
            return Err(error);
        }
    };

    copy_bidirectional(&mut tun, &mut local).await?;
    Ok(())
}

async fn io_timeout<F, T>(duration: Duration, fut: F) -> std::io::Result<T>
where
    F: Future<Output = std::io::Result<T>>,
{
    tokio::time::timeout(duration, fut)
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "control i/o timed out"))?
}
