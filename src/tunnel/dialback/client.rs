use std::sync::Arc;
use std::time::Duration;

use log::error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy_bidirectional};
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::time::Instant;

use crate::admin::ClientReverseTracker;
use crate::tunnel::{
    MAX_REVERSE_POOL_SIZE, OpenTunnel, Tunnel,
    client::{ReverseTunnel, register_reverse_tunnels},
    protocol::{
        CTRL_OPEN_REVERSE, CTRL_PONG, ReverseToken, TYPE_CONTROL, TYPE_TCP_REV, invalid_data,
    },
};

use super::{ControlTimeouts, timeout_io};

const MAX_PENDING_REJECTS: usize = 64;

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

pub(super) async fn run_dialback_reverse_tunnels_with_timeouts<O>(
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

    let mut tun = timeout_io(
        timeouts.attach_timeout,
        "control i/o timed out",
        opener.open_tunnel(),
    )
    .await?;

    let session_token = timeout_io(
        timeouts.read_timeout,
        "reverse registration timed out",
        async {
            tun.write_u8(TYPE_CONTROL).await?;
            register_reverse_tunnels(&mut tun, reverse_tunnels, tracker).await?;
            tun.send_register_reverse_end().await?;
            tun.read_session_ready().await
        },
    )
    .await?;

    let pool_size = pool_size.min(MAX_REVERSE_POOL_SIZE);
    let standby_slots = (pool_size > 0).then(|| Arc::new(Semaphore::new(pool_size)));
    // Dropping `_shutdown_tx` when this session ends cancels all idle standby
    // tasks without disturbing already-claimed active connections.
    let (_shutdown_tx, shutdown_rx) = watch::channel(());

    let (reject_tx, mut reject_rx) = mpsc::channel::<ReverseToken>(MAX_PENDING_REJECTS);
    let mut ping = timeouts.ping_interval();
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
                        let token = timeouts.io(tun.read_reverse_token()).await?;
                        let target = timeouts.io(tun.read_str8()).await?;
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
                        return Err(invalid_data(format!("unknown control message: {typ}")));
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
                timeouts.io(tun.send_ping()).await?;
            }
            Some(token) = reject_rx.recv() => {
                timeouts.io(tun.send_open_reject(token)).await?;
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
    opener: O,
    session_token: ReverseToken,
    permit: OwnedSemaphorePermit,
    mut shutdown_rx: watch::Receiver<()>,
    timeouts: ControlTimeouts,
) -> std::io::Result<()>
where
    O: OpenTunnel,
{
    let started = Instant::now();
    let (mut tun, target) =
        match wait_for_standby_claim(opener, session_token, &mut shutdown_rx, timeouts).await {
            Ok(Some(claimed)) => claimed,
            Ok(None) => return Ok(()),
            Err(error) => {
                wait_standby_backoff(&mut shutdown_rx, started, timeouts.standby_retry_delay).await;
                return Err(error);
            }
        };

    // Release the standby slot before serving the active stream so the control
    // loop immediately warms a replacement in parallel.
    drop(permit);

    serve_claimed_standby(&mut tun, &target, timeouts).await
}

async fn wait_for_standby_claim<O>(
    mut opener: O,
    session_token: ReverseToken,
    shutdown_rx: &mut watch::Receiver<()>,
    timeouts: ControlTimeouts,
) -> std::io::Result<Option<(Tunnel<O::S, O::R>, String)>>
where
    O: OpenTunnel,
{
    let mut tun = tokio::select! {
        _ = shutdown_rx.changed() => return Ok(None),
        res = timeout_io(
            timeouts.attach_timeout,
            "standby reverse tunnel connect timed out",
            async {
                let mut tun = opener.open_tunnel().await?;
                tun.send_reverse_standby(session_token).await?;
                Ok(tun)
            },
        ) => res?,
    };

    let mut ping = timeouts.ping_interval();
    let mut read_deadline = Instant::now() + timeouts.read_timeout;

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => return Ok(None),
            op = tun.read_u8() => {
                match op? {
                    CTRL_PONG => {
                        read_deadline = Instant::now() + timeouts.read_timeout;
                    }
                    TYPE_TCP_REV => {
                        let target = timeouts.io(tun.read_str8()).await?;
                        return Ok(Some((tun, target)));
                    }
                    typ => {
                        return Err(invalid_data(format!("unexpected standby message: {typ}")));
                    }
                }
            }
            _ = ping.tick() => {
                timeouts.io(tun.send_ping()).await?;
            }
            _ = tokio::time::sleep_until(read_deadline) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "standby reverse tunnel keepalive timed out",
                ));
            }
        }
    }
}

async fn serve_claimed_standby<S, R>(
    tun: &mut Tunnel<S, R>,
    target: &str,
    timeouts: ControlTimeouts,
) -> std::io::Result<()>
where
    S: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    let mut local = match timeout_io(
        timeouts.attach_timeout,
        format!("connect reverse target {target} timed out"),
        TcpStream::connect(target),
    )
    .await
    {
        Ok(stream) => stream,
        Err(error) => {
            let _ = timeouts.io(tun.send_standby_err()).await;
            return Err(error);
        }
    };
    let _ = local.set_nodelay(true);

    timeouts.io(tun.send_standby_ack()).await?;
    copy_bidirectional(tun, &mut local).await?;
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
    let (mut local, mut tun) = match timeout_io(
        attach_timeout,
        format!("reverse tunnel attach to {target} timed out"),
        async {
            let local = TcpStream::connect(&target).await?;
            let _ = local.set_nodelay(true);

            let mut tun = opener.open_tunnel().await?;
            tun.send_reverse_attach(token).await?;
            Ok((local, tun))
        },
    )
    .await
    {
        Ok(pair) => pair,
        Err(error) => {
            let _ = reject_tx.try_send(token);
            return Err(error);
        }
    };

    copy_bidirectional(&mut tun, &mut local).await?;
    Ok(())
}
