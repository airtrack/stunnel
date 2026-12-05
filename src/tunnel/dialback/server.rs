use std::task::Poll;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::Instant;

use crate::admin::ServerReverseTracker;
use crate::tunnel::{
    Tunnel,
    protocol::{CTRL_ACK, CTRL_ERR, CTRL_OPEN_REJECT, CTRL_PING, ReverseToken, invalid_data},
    server::accept_reverse_registrations,
};

use super::{
    ControlTimeouts,
    sessions::{MAX_PENDING_PER_SESSION, ReverseSession, ReverseSessions, StandbyJob},
    timeout_io,
};

// Polls all reverse TCP listeners of a control session in round-robin order so
// a single task drives both control I/O and listener accepts without channels.
struct ReverseListeners {
    entries: Vec<(TcpListener, String)>,
    next: usize,
}

impl ReverseListeners {
    fn new(entries: Vec<(TcpListener, String)>) -> Self {
        Self { entries, next: 0 }
    }

    async fn accept(&mut self) -> std::io::Result<(TcpStream, &str)> {
        let len = self.entries.len();
        if len == 0 {
            return std::future::pending().await;
        }

        let (stream, index) = std::future::poll_fn(|cx| {
            for offset in 0..len {
                let idx = (self.next + offset) % len;
                match self.entries[idx].0.poll_accept(cx) {
                    Poll::Ready(Ok((stream, _))) => {
                        self.next = (idx + 1) % len;
                        return Poll::Ready(Ok((stream, idx)));
                    }
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => {}
                }
            }
            Poll::Pending
        })
        .await?;

        Ok((stream, &self.entries[index].1))
    }
}

// Handles the control connection of a standalone transport (tlstcp). After
// registration, one task polls all reverse listeners and the control stream
// together: accepted external TCP connections claim a pre-warmed standby
// tunnel when available, and fall back to slow-path CTRL_OPEN_REVERSE dial-back
// when the standby pool is empty.
pub(in crate::tunnel) async fn run_control<S, R>(
    mut tun: Tunnel<S, R>,
    sessions: ReverseSessions<S, R>,
    reverse_tracker: ServerReverseTracker,
    timeouts: ControlTimeouts,
) -> std::io::Result<()>
where
    S: AsyncWrite + Send + Unpin + 'static,
    R: AsyncRead + Send + Unpin + 'static,
{
    let (entries, _guards) = timeout_io(
        timeouts.read_timeout,
        "reverse registration timed out",
        accept_reverse_registrations(&mut tun, &reverse_tracker),
    )
    .await?;

    let mut listeners = ReverseListeners::new(entries);
    // Register the session before sending CTRL_SESSION_READY so standby
    // connections dialed immediately by the client always find the session.
    let session = sessions.begin_session()?;
    timeouts.io(tun.send_session_ready(session.token())).await?;

    let mut read_deadline = Instant::now() + timeouts.read_timeout;

    loop {
        tokio::select! {
            // Reading a single opcode byte keeps the select branch cancel-safe:
            // if a listener accept wins, no multi-byte frame has been partially read.
            op = tun.read_u8() => {
                match op? {
                    CTRL_PING => {
                        read_deadline = Instant::now() + timeouts.read_timeout;
                        timeouts.io(tun.send_pong()).await?;
                    }
                    CTRL_OPEN_REJECT => {
                        let token = timeouts.io(tun.read_reverse_token()).await?;
                        read_deadline = Instant::now() + timeouts.read_timeout;
                        session.remove(token);
                    }
                    typ => {
                        return Err(invalid_data(format!("unknown control message: {typ}")));
                    }
                }
            }
            accepted = listeners.accept() => {
                let (stream, target) = match accepted {
                    Ok(accepted) => accepted,
                    Err(error) if is_transient_accept_error(&error) => continue,
                    Err(error) => return Err(error),
                };
                let _ = stream.set_nodelay(true);
                let target = target.to_owned();

                if let Some((stream, target)) = try_claim_standby(&session, stream, target) {
                    start_dialback_relay(&mut tun, &sessions, &session, stream, target, timeouts)
                        .await?;
                }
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

pub(in crate::tunnel) async fn handle_attach<S, R>(
    mut tun: Tunnel<S, R>,
    sessions: ReverseSessions<S, R>,
    timeouts: ControlTimeouts,
) -> std::io::Result<()>
where
    S: Unpin,
    R: AsyncRead + Unpin,
{
    let token = timeouts.io(tun.read_reverse_token()).await?;
    if !sessions.attach(token, tun) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "unknown or expired reverse tunnel token",
        ));
    }
    Ok(())
}

// Fast path: hand off directly to a pre-warmed standby tunnel. Returns the
// original `(stream, target)` if the pool is empty or every queued standby
// already closed, so the caller can fall back to slow-path dial-back.
fn try_claim_standby<S, R>(
    session: &ReverseSession<S, R>,
    stream: TcpStream,
    target: String,
) -> Option<(TcpStream, String)> {
    let mut job = StandbyJob { stream, target };
    while let Some(claim_tx) = session.pop_standby() {
        match claim_tx.send(job) {
            Ok(()) => return None,
            Err(returned) => job = returned,
        }
    }
    Some((job.stream, job.target))
}

async fn start_dialback_relay<S, R>(
    tun: &mut Tunnel<S, R>,
    sessions: &ReverseSessions<S, R>,
    session: &ReverseSession<S, R>,
    stream: TcpStream,
    target: String,
    timeouts: ControlTimeouts,
) -> std::io::Result<()>
where
    S: AsyncWrite + Send + Unpin + 'static,
    R: AsyncRead + Send + Unpin + 'static,
{
    let Some((token, rx)) = session.allocate()? else {
        log::warn!(
            "reverse proxy to {target}: pending connection limit ({MAX_PENDING_PER_SESSION}) reached"
        );
        return Ok(());
    };

    if let Err(error) = timeouts.io(tun.send_open_reverse(token, &target)).await {
        session.remove(token);
        return Err(error);
    }

    let sessions = sessions.clone();
    let session_token = session.token();
    let attach_timeout = timeouts.attach_timeout;
    tokio::spawn(async move {
        relay_dialback_tunnel(sessions, session_token, token, rx, stream, attach_timeout)
            .await
            .inspect_err(|error| {
                log::error!("reverse tunnel to {target} error: {error}");
            })
            .ok();
    });
    Ok(())
}

async fn relay_dialback_tunnel<S, R>(
    sessions: ReverseSessions<S, R>,
    session_token: ReverseToken,
    token: ReverseToken,
    rx: oneshot::Receiver<Tunnel<S, R>>,
    mut stream: TcpStream,
    attach_timeout: Duration,
) -> std::io::Result<()>
where
    S: AsyncWrite + Send + Unpin,
    R: AsyncRead + Send + Unpin,
{
    let mut data_tun = match tokio::time::timeout(attach_timeout, rx).await {
        Ok(Ok(data_tun)) => data_tun,
        Ok(Err(_)) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                "reverse tunnel rejected or control closed",
            ));
        }
        Err(_) => {
            sessions.remove(session_token, token);
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "reverse tunnel attach timed out",
            ));
        }
    };

    copy_bidirectional(&mut data_tun, &mut stream).await?;
    Ok(())
}

// Holds a pre-warmed standby reverse tunnel while answering client pings. Once
// claimed by an accepted external connection, activates the tunnel with
// TYPE_TCP_REV + target, waits for client CTRL_ACK (ignoring any in-flight
// CTRL_PING), and relays traffic bidirectionally.
pub(in crate::tunnel) async fn handle_standby<S, R>(
    mut tun: Tunnel<S, R>,
    sessions: ReverseSessions<S, R>,
    timeouts: ControlTimeouts,
) -> std::io::Result<()>
where
    S: AsyncWrite + Send + Unpin + 'static,
    R: AsyncRead + Send + Unpin + 'static,
{
    let session_token = timeouts.io(tun.read_reverse_token()).await?;
    let Some((guard, mut claim_rx)) = sessions.register_standby(session_token) else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "unknown control session or standby pool full",
        ));
    };

    let mut read_deadline = Instant::now() + timeouts.read_timeout;
    let job = loop {
        tokio::select! {
            claimed = &mut claim_rx => {
                match claimed {
                    Ok(job) => break job,
                    Err(_) => return Ok(()),
                }
            }
            op = tun.read_u8() => {
                match op? {
                    CTRL_PING => {
                        read_deadline = Instant::now() + timeouts.read_timeout;
                        timeouts.io(tun.send_pong()).await?;
                    }
                    typ => {
                        return Err(invalid_data(format!(
                            "unexpected standby control message: {typ}"
                        )));
                    }
                }
            }
            _ = tokio::time::sleep_until(read_deadline) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "standby reverse tunnel keepalive timed out",
                ));
            }
        }
    };

    // Already popped from the session's standby queue by the claimer.
    guard.defuse();

    let StandbyJob { mut stream, target } = job;
    activate_standby(&mut tun, &target, timeouts).await?;
    copy_bidirectional(&mut tun, &mut stream).await?;
    Ok(())
}

async fn activate_standby<S, R>(
    tun: &mut Tunnel<S, R>,
    target: &str,
    timeouts: ControlTimeouts,
) -> std::io::Result<()>
where
    S: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    timeout_io(
        timeouts.attach_timeout,
        format!("standby reverse activation for {target} timed out"),
        async {
            tun.send_standby_open(target).await?;
            loop {
                match tun.read_u8().await? {
                    CTRL_PING => continue,
                    CTRL_ACK => return Ok(()),
                    CTRL_ERR => {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::ConnectionRefused,
                            format!("reverse target {target} refused by client"),
                        ));
                    }
                    typ => {
                        return Err(invalid_data(format!(
                            "unexpected standby activation reply: {typ}"
                        )));
                    }
                }
            }
        },
    )
    .await
}

fn is_transient_accept_error(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::Interrupted
    )
}
