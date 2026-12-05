use std::{
    collections::{HashMap, VecDeque},
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
    task::Poll,
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy_bidirectional},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::oneshot,
    time::Instant,
};

use crate::admin::{ServerReverseGuard, ServerReverseTracker};
use crate::metrics::{UdpDirection, record_reverse_registration, record_udp_datagram};
use crate::tlstcp::MAX_REVERSE_POOL_SIZE;
use crate::tunnel::{
    AcceptTunnel, AsyncReadDatagramExt, AsyncWriteDatagramExt, CTRL_ACK, CTRL_ERR,
    CTRL_OPEN_REJECT, CTRL_PING, CTRL_REGISTER_REVERSE, CTRL_REGISTER_REVERSE_END, ControlTimeouts,
    OpenTunnel, ReverseToken, TYPE_CONTROL, TYPE_TCP_FWD, TYPE_TCP_REV, TYPE_TCP_REV_ATTACH,
    TYPE_TCP_REV_STANDBY, TYPE_UDP_FWD, Tunnel,
};

const MAX_PENDING_PER_SESSION: usize = 256;

type PendingAttach<S, R> = (ReverseToken, oneshot::Receiver<Tunnel<S, R>>);

struct PendingEntry<S, R> {
    session_id: u64,
    tx: oneshot::Sender<Tunnel<S, R>>,
}

#[derive(Debug)]
struct StandbyJob {
    stream: TcpStream,
    target: String,
}

struct StandbySlot {
    id: u64,
    tx: oneshot::Sender<StandbyJob>,
}

struct SessionStandby {
    slots: VecDeque<StandbySlot>,
}

struct SessionsState<S, R> {
    next_session_id: u64,
    next_standby_id: u64,
    entries: HashMap<ReverseToken, PendingEntry<S, R>>,
    counts: HashMap<u64, usize>,
    standby: HashMap<ReverseToken, SessionStandby>,
}

/// Coordinates active dial-back reverse control sessions on a standalone
/// transport (tlstcp): each session owns a FIFO pool of pre-warmed standby
/// connections (`TYPE_TCP_REV_STANDBY`) and pending slow-path dial-back tokens
/// (`TYPE_TCP_REV_ATTACH`).
pub struct ReverseSessions<S, R> {
    state: Arc<Mutex<SessionsState<S, R>>>,
}

impl<S, R> Clone for ReverseSessions<S, R> {
    fn clone(&self) -> Self {
        Self {
            state: Arc::clone(&self.state),
        }
    }
}

impl<S, R> Default for ReverseSessions<S, R> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S, R> ReverseSessions<S, R> {
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(SessionsState {
                next_session_id: 0,
                next_standby_id: 0,
                entries: HashMap::new(),
                counts: HashMap::new(),
                standby: HashMap::new(),
            })),
        }
    }

    fn begin_session(&self) -> std::io::Result<ReverseSession<S, R>> {
        let mut session_token = ReverseToken::random()?;
        let mut state = self.state.lock().unwrap();
        while state.standby.contains_key(&session_token) {
            session_token = ReverseToken::random()?;
        }
        let session_id = state.next_session_id;
        state.next_session_id += 1;
        state.standby.insert(
            session_token,
            SessionStandby {
                slots: VecDeque::new(),
            },
        );
        Ok(ReverseSession {
            session_id,
            session_token,
            sessions: self.clone(),
        })
    }

    fn register_standby(
        &self,
        session_token: ReverseToken,
    ) -> Option<(StandbyGuard<S, R>, oneshot::Receiver<StandbyJob>)> {
        let mut state = self.state.lock().unwrap();
        let next_id = state.next_standby_id;
        let pool = state.standby.get_mut(&session_token)?;
        if pool.slots.len() >= MAX_REVERSE_POOL_SIZE {
            return None;
        }
        let (tx, rx) = oneshot::channel();
        pool.slots.push_back(StandbySlot { id: next_id, tx });
        state.next_standby_id += 1;
        Some((
            StandbyGuard {
                session_token,
                id: next_id,
                sessions: self.clone(),
                armed: true,
            },
            rx,
        ))
    }

    fn pop_standby(&self, session_token: ReverseToken) -> Option<oneshot::Sender<StandbyJob>> {
        let mut state = self.state.lock().unwrap();
        state
            .standby
            .get_mut(&session_token)?
            .slots
            .pop_front()
            .map(|slot| slot.tx)
    }

    fn remove_standby(&self, session_token: ReverseToken, standby_id: u64) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(pool) = state.standby.get_mut(&session_token) {
            pool.slots.retain(|slot| slot.id != standby_id);
        }
    }

    fn allocate(&self, session_id: u64) -> std::io::Result<Option<PendingAttach<S, R>>> {
        let mut token = ReverseToken::random()?;
        let mut state = self.state.lock().unwrap();
        if state.counts.get(&session_id).copied().unwrap_or(0) >= MAX_PENDING_PER_SESSION {
            return Ok(None);
        }
        while state.entries.contains_key(&token) {
            token = ReverseToken::random()?;
        }
        let (tx, rx) = oneshot::channel();
        state.entries.insert(token, PendingEntry { session_id, tx });
        *state.counts.entry(session_id).or_insert(0) += 1;
        Ok(Some((token, rx)))
    }

    pub(crate) fn attach(&self, token: ReverseToken, tun: Tunnel<S, R>) -> bool {
        let entry = {
            let mut state = self.state.lock().unwrap();
            let Some(entry) = state.entries.remove(&token) else {
                return false;
            };
            decrement_count(&mut state.counts, entry.session_id);
            entry
        };
        entry.tx.send(tun).is_ok()
    }

    pub(crate) fn remove(&self, session_id: u64, token: ReverseToken) -> bool {
        let removed = {
            let mut state = self.state.lock().unwrap();
            match state.entries.get(&token) {
                Some(entry) if entry.session_id == session_id => {
                    let entry = state.entries.remove(&token).unwrap();
                    decrement_count(&mut state.counts, session_id);
                    Some(entry)
                }
                _ => None,
            }
        };
        removed.is_some()
    }

    fn clear_session(&self, session_id: u64, session_token: ReverseToken) {
        let _removed_standby = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state
                .entries
                .retain(|_, entry| entry.session_id != session_id);
            state.counts.remove(&session_id);
            state.standby.remove(&session_token)
        };
    }

    #[cfg(test)]
    pub(crate) fn pending_len(&self) -> usize {
        self.state.lock().unwrap().entries.len()
    }

    #[cfg(test)]
    pub(crate) fn standby_len(&self) -> usize {
        self.state
            .lock()
            .unwrap()
            .standby
            .values()
            .map(|pool| pool.slots.len())
            .sum()
    }
}

fn decrement_count(counts: &mut HashMap<u64, usize>, session_id: u64) {
    if let Some(count) = counts.get_mut(&session_id) {
        *count -= 1;
        if *count == 0 {
            counts.remove(&session_id);
        }
    }
}

struct ReverseSession<S, R> {
    session_id: u64,
    session_token: ReverseToken,
    sessions: ReverseSessions<S, R>,
}

impl<S, R> ReverseSession<S, R> {
    fn id(&self) -> u64 {
        self.session_id
    }

    fn token(&self) -> ReverseToken {
        self.session_token
    }

    fn pop_standby(&self) -> Option<oneshot::Sender<StandbyJob>> {
        self.sessions.pop_standby(self.session_token)
    }

    fn allocate(&self) -> std::io::Result<Option<PendingAttach<S, R>>> {
        self.sessions.allocate(self.session_id)
    }

    fn remove(&self, token: ReverseToken) -> bool {
        self.sessions.remove(self.session_id, token)
    }
}

impl<S, R> Drop for ReverseSession<S, R> {
    fn drop(&mut self) {
        self.sessions
            .clear_session(self.session_id, self.session_token);
    }
}

struct StandbyGuard<S, R> {
    session_token: ReverseToken,
    id: u64,
    sessions: ReverseSessions<S, R>,
    armed: bool,
}

impl<S, R> StandbyGuard<S, R> {
    fn defuse(mut self) {
        self.armed = false;
    }
}

impl<S, R> Drop for StandbyGuard<S, R> {
    fn drop(&mut self) {
        if self.armed {
            self.sessions.remove_standby(self.session_token, self.id);
        }
    }
}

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

enum Incoming<S, R> {
    Udp(Tunnel<S, R>),
    Tcp((Tunnel<S, R>, String)),
    Control(Tunnel<S, R>),
}

// Reads the tunnel type of a tunnel and classifies it into Incoming.
async fn into_incoming<S, R>(mut tun: Tunnel<S, R>) -> std::io::Result<Incoming<S, R>>
where
    S: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    match tun.read_u8().await? {
        TYPE_UDP_FWD => Ok(Incoming::Udp(tun)),
        TYPE_TCP_FWD => {
            let addr = tun.read_str8().await?;
            Ok(Incoming::Tcp((tun, addr)))
        }
        TYPE_CONTROL => Ok(Incoming::Control(tun)),
        typ => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("invalid tunnel type: {typ}"),
        )),
    }
}

// Handles one connection: accepts tunnels and spawns a task per tunnel, so
// reading the tunnel type of one tunnel never blocks accepting the others.
// The control tunnel task owns the reverse listeners of the connection: they
// are joined with the control tunnel and end when it dies, and the control
// tunnel is finished so the client reconnects and re-registers.
pub async fn handle_all_kinds_tunnels<O, A>(
    opener: O,
    mut acceptor: A,
    reverse_tracker: ServerReverseTracker,
) -> std::io::Result<()>
where
    O: OpenTunnel,
    A: AcceptTunnel,
{
    loop {
        let tun = acceptor.accept_tunnel().await?;

        let opener = opener.clone();
        let reverse_tracker = reverse_tracker.clone();

        tokio::spawn(async move {
            match into_incoming(tun).await {
                Ok(Incoming::Control(tun)) => {
                    // the control tunnel is the liveness signal of the
                    // connection: when it dies, the joined reverse listeners
                    // end with it, and the tunnel is finished so the client
                    // reconnects and re-registers
                    handle_control_tunnel(tun, opener, reverse_tracker)
                        .await
                        .inspect_err(|error| {
                            log::error!("control tunnel error: {error}");
                        })
                        .ok();
                }
                Ok(Incoming::Udp(tun)) => {
                    handle_udp_tunnel(tun)
                        .await
                        .inspect_err(|error| {
                            log::error!("handle udp tunnel error: {error}");
                        })
                        .ok();
                }
                Ok(Incoming::Tcp((tun, destination))) => {
                    handle_tcp_tunnel(tun, destination)
                        .await
                        .inspect_err(|error| {
                            log::error!("handle tcp tunnel error: {error}");
                        })
                        .ok();
                }
                Err(error) => {
                    log::error!("accept tunnel error: {error}");
                }
            }
        });
    }
}

// Handles one standalone transport connection (tlstcp): dispatches forward
// TCP/UDP tunnels, reverse control sessions, pre-warmed standby reverse
// tunnels, and slow-path dial-back reverse attachments.
pub async fn handle_standalone_tunnel<S, R>(
    tun: Tunnel<S, R>,
    sessions: ReverseSessions<S, R>,
    reverse_tracker: ServerReverseTracker,
) -> std::io::Result<()>
where
    S: AsyncWrite + Send + Unpin + 'static,
    R: AsyncRead + Send + Unpin + 'static,
{
    handle_standalone_tunnel_with_timeouts(
        tun,
        sessions,
        reverse_tracker,
        ControlTimeouts::default(),
    )
    .await
}

pub(crate) async fn handle_standalone_tunnel_with_timeouts<S, R>(
    mut tun: Tunnel<S, R>,
    sessions: ReverseSessions<S, R>,
    reverse_tracker: ServerReverseTracker,
    timeouts: ControlTimeouts,
) -> std::io::Result<()>
where
    S: AsyncWrite + Send + Unpin + 'static,
    R: AsyncRead + Send + Unpin + 'static,
{
    match tun.read_u8().await? {
        TYPE_UDP_FWD => {
            handle_udp_tunnel(tun).await?;
            Ok(())
        }
        TYPE_TCP_FWD => {
            let destination = tun.read_str8().await?;
            handle_tcp_tunnel(tun, destination).await?;
            Ok(())
        }
        TYPE_CONTROL => run_dialback_control(tun, sessions, reverse_tracker, timeouts).await,
        TYPE_TCP_REV_ATTACH => {
            let token = io_timeout(timeouts.io_timeout, tun.read_reverse_token()).await?;
            if !sessions.attach(token, tun) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "unknown or expired reverse tunnel token",
                ));
            }
            Ok(())
        }
        TYPE_TCP_REV_STANDBY => handle_standby_tunnel(tun, sessions, timeouts).await,
        typ => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("invalid tunnel type: {typ}"),
        )),
    }
}

async fn handle_tcp_tunnel<S, R>(
    mut tun: Tunnel<S, R>,
    destination: String,
) -> std::io::Result<(u64, u64)>
where
    S: AsyncWrite + Send + Unpin,
    R: AsyncRead + Send + Unpin,
{
    let mut stream = TcpStream::connect(destination).await?;
    tun.response(stream.local_addr()?).await?;
    copy_bidirectional(&mut tun, &mut stream).await
}

async fn handle_udp_tunnel<S, R>(mut tun: Tunnel<S, R>) -> std::io::Result<(u64, u64)>
where
    S: AsyncWrite + Send + Unpin,
    R: AsyncRead + Send + Unpin,
{
    let socket = UdpSocket::bind("0.0.0.0:0").await?;
    tun.response(socket.local_addr()?).await?;
    copy_bidirectional_udp_socket(tun, &socket).await
}

async fn copy_bidirectional_udp_socket<S, R>(
    mut tun: Tunnel<S, R>,
    socket: &UdpSocket,
) -> std::io::Result<(u64, u64)>
where
    S: AsyncWrite + Send + Unpin,
    R: AsyncRead + Send + Unpin,
{
    async fn r<S>(socket: &UdpSocket, send: &mut S) -> std::io::Result<()>
    where
        S: AsyncWrite + Send + Unpin,
    {
        let mut buf = [0u8; 1500];
        loop {
            let (n, from) = socket.recv_from(&mut buf).await?;
            send.send_datagram(&buf[..n], from).await?;
            record_udp_datagram(UdpDirection::Down, n);
        }
    }

    async fn w<R>(socket: &UdpSocket, recv: &mut R) -> std::io::Result<()>
    where
        R: AsyncRead + Send + Unpin,
    {
        let mut buf = [0u8; 1500];
        loop {
            let (n, target) = recv.recv_datagram(&mut buf).await?;
            socket.send_to(&buf[..n], target).await?;
            record_udp_datagram(UdpDirection::Up, n);
        }
    }

    let (send, recv) = tun.split();
    futures::try_join!(r(socket, send), w(socket, recv)).map(|_| (0, 0))
}

// Accepts TCP connections on the reverse listener and sends them back to the
// client as reverse tunnels. The client connects to `target` on its side and
// responds with its bind addr, then data is copied bidirectionally.
async fn handle_reverse_tunnels<O>(
    listener: TcpListener,
    target: String,
    opener: O,
) -> std::io::Result<()>
where
    O: OpenTunnel,
{
    loop {
        let (mut stream, _) = listener.accept().await?;

        let mut opener = opener.clone();
        let target = target.clone();

        tokio::spawn(async move {
            let result = async {
                let mut tun = opener.open_tunnel().await?;

                tun.write_u8(TYPE_TCP_REV).await?;
                tun.write_str8(&target).await?;

                // client connects to its local target and responds with its bind addr
                tun.read_str8().await?;

                copy_bidirectional(&mut tun, &mut stream).await?;
                Ok::<(), std::io::Error>(())
            }
            .await;

            if let Err(error) = result {
                log::error!("reverse tunnel to {target} error: {error}");
            }
        });
    }
}

// Handles the control tunnel of a multiplexed connection (QUIC). Reads reverse
// proxy registrations and binds their listeners until the client signals the
// end of registration, then holds the control tunnel together with the
// listeners so they all end when any of them fails, typically the control
// tunnel dying.
async fn handle_control_tunnel<S, R, O>(
    mut tun: Tunnel<S, R>,
    opener: O,
    reverse_tracker: ServerReverseTracker,
) -> std::io::Result<()>
where
    S: AsyncWrite + Send + Unpin,
    R: AsyncRead + Send + Unpin,
    O: OpenTunnel,
{
    let (listeners, guards) = accept_reverse_registrations(&mut tun, &reverse_tracker).await?;

    // registration done: the control tunnel becomes the holder of the
    // connection, run it together with the reverse listeners
    let mut futs: Vec<Pin<Box<dyn Future<Output = std::io::Result<()>> + Send>>> = Vec::new();
    for (listener, target) in listeners {
        futs.push(Box::pin(handle_reverse_tunnels(
            listener,
            target,
            opener.clone(),
        )));
    }
    futs.push(Box::pin(hold_control_tunnel(tun)));

    let result = futures::future::try_join_all(futs).await.map(|_| ());
    drop(guards);
    result
}

async fn accept_reverse_registrations<S, R>(
    tun: &mut Tunnel<S, R>,
    reverse_tracker: &ServerReverseTracker,
) -> std::io::Result<(Vec<(TcpListener, String)>, Vec<ServerReverseGuard>)>
where
    S: AsyncWrite + Send + Unpin,
    R: AsyncRead + Send + Unpin,
{
    let mut listeners = Vec::new();
    let mut guards = Vec::new();
    loop {
        match tun.read_u8().await? {
            CTRL_REGISTER_REVERSE => {
                let listen = tun.read_str8().await?;
                let target = tun.read_str8().await?;

                match TcpListener::bind(&listen).await {
                    Ok(listener) => {
                        let bind = listener.local_addr()?.to_string();
                        log::info!("reverse listener {listen} -> {target} bound: {bind}");
                        record_reverse_registration(true);

                        tun.send_control_ack(&bind).await?;

                        guards.push(reverse_tracker.register(listen, bind, target.clone()));
                        listeners.push((listener, target));
                    }
                    Err(error) => {
                        let reason = error.to_string();
                        record_reverse_registration(false);
                        tun.send_control_err(&reason).await?;
                        log::error!("bind reverse listener {listen} failed: {reason}");
                    }
                }
            }
            CTRL_REGISTER_REVERSE_END => break,
            typ => {
                let reason = format!("unknown control message: {typ}");
                tun.send_control_err(&reason).await?;
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, reason));
            }
        }
    }
    Ok((listeners, guards))
}

// Handles the control connection of a standalone transport (tlstcp). After
// registration, one task polls all reverse listeners and the control stream
// together: accepted external TCP connections claim a pre-warmed standby
// tunnel when available, and fall back to slow-path CTRL_OPEN_REVERSE dial-back
// when the standby pool is empty.
async fn run_dialback_control<S, R>(
    mut tun: Tunnel<S, R>,
    sessions: ReverseSessions<S, R>,
    reverse_tracker: ServerReverseTracker,
    timeouts: ControlTimeouts,
) -> std::io::Result<()>
where
    S: AsyncWrite + Send + Unpin + 'static,
    R: AsyncRead + Send + Unpin + 'static,
{
    let (entries, _guards) = tokio::time::timeout(
        timeouts.read_timeout,
        accept_reverse_registrations(&mut tun, &reverse_tracker),
    )
    .await
    .map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "reverse registration timed out",
        )
    })??;

    let mut listeners = ReverseListeners::new(entries);
    // Register the session before sending CTRL_SESSION_READY so standby
    // connections dialed immediately by the client always find the session.
    let session = sessions.begin_session()?;
    io_timeout(timeouts.io_timeout, tun.send_session_ready(session.token())).await?;

    let mut read_deadline = Instant::now() + timeouts.read_timeout;

    'control: loop {
        tokio::select! {
            // Reading a single opcode byte keeps the select branch cancel-safe:
            // if a listener accept wins, no multi-byte frame has been partially read.
            op = tun.read_u8() => {
                match op? {
                    CTRL_PING => {
                        read_deadline = Instant::now() + timeouts.read_timeout;
                        io_timeout(timeouts.io_timeout, tun.send_pong()).await?;
                    }
                    CTRL_OPEN_REJECT => {
                        let token = io_timeout(timeouts.io_timeout, tun.read_reverse_token()).await?;
                        read_deadline = Instant::now() + timeouts.read_timeout;
                        session.remove(token);
                    }
                    typ => {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!("unknown control message: {typ}"),
                        ));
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

                // Fast path: hand off directly to a pre-warmed standby tunnel.
                let mut job = StandbyJob { stream, target };
                while let Some(claim_tx) = session.pop_standby() {
                    match claim_tx.send(job) {
                        Ok(()) => continue 'control,
                        Err(returned) => job = returned,
                    }
                }

                // Slow path: standby pool is empty, ask client to dial back.
                let StandbyJob { mut stream, target } = job;
                let Some((token, rx)) = session.allocate()? else {
                    log::warn!(
                        "reverse proxy to {target}: pending connection limit ({MAX_PENDING_PER_SESSION}) reached"
                    );
                    continue;
                };

                if let Err(error) =
                    io_timeout(timeouts.io_timeout, tun.send_open_reverse(token, &target)).await
                {
                    session.remove(token);
                    return Err(error);
                }

                let sessions = sessions.clone();
                let session_id = session.id();
                let attach_timeout = timeouts.attach_timeout;
                tokio::spawn(async move {
                    let result = async {
                        let mut data_tun = match tokio::time::timeout(attach_timeout, rx).await {
                            Ok(Ok(data_tun)) => data_tun,
                            Ok(Err(_)) => {
                                return Err(std::io::Error::new(
                                    std::io::ErrorKind::ConnectionAborted,
                                    "reverse tunnel rejected or control closed",
                                ));
                            }
                            Err(_) => {
                                sessions.remove(session_id, token);
                                return Err(std::io::Error::new(
                                    std::io::ErrorKind::TimedOut,
                                    "reverse tunnel attach timed out",
                                ));
                            }
                        };

                        copy_bidirectional(&mut data_tun, &mut stream).await?;
                        Ok::<(), std::io::Error>(())
                    }
                    .await;

                    if let Err(error) = result {
                        log::error!("reverse tunnel to {target} error: {error}");
                    }
                });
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

// Holds a pre-warmed standby reverse tunnel while answering client pings. Once
// claimed by an accepted external connection, activates the tunnel with
// TYPE_TCP_REV + target, waits for client CTRL_ACK (ignoring any in-flight
// CTRL_PING), and relays traffic bidirectionally.
async fn handle_standby_tunnel<S, R>(
    mut tun: Tunnel<S, R>,
    sessions: ReverseSessions<S, R>,
    timeouts: ControlTimeouts,
) -> std::io::Result<()>
where
    S: AsyncWrite + Send + Unpin + 'static,
    R: AsyncRead + Send + Unpin + 'static,
{
    let session_token = io_timeout(timeouts.io_timeout, tun.read_reverse_token()).await?;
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
                        io_timeout(timeouts.io_timeout, tun.send_pong()).await?;
                    }
                    typ => {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!("unexpected standby control message: {typ}"),
                        ));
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
    let deadline = Instant::now() + timeouts.attach_timeout;
    tokio::time::timeout_at(deadline, async {
        tun.send_standby_open(&target).await?;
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
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("unexpected standby activation reply: {typ}"),
                    ));
                }
            }
        }
    })
    .await
    .map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("standby reverse activation for {target} timed out"),
        )
    })??;

    copy_bidirectional(&mut tun, &mut stream).await?;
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

fn is_transient_accept_error(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::Interrupted
    )
}

// Holds the control tunnel open after registration: reads until the
// connection dies, ending the joined reverse listeners with it. A closed
// control tunnel is treated as an error so try_join_all tears everything
// down instead of waiting on the never-ending listeners.
async fn hold_control_tunnel<S, R>(mut tun: Tunnel<S, R>) -> std::io::Result<()>
where
    S: Send + Unpin,
    R: AsyncRead + Send + Unpin,
{
    let mut buf = [0u8; 64];
    loop {
        match tun.read(&mut buf).await {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "control tunnel closed",
                ));
            }
            Ok(_) => {}
            Err(error) => return Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use rcgen::{CertifiedKey, generate_simple_self_signed};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

    use super::*;
    use crate::admin::{ClientReverseTracker, ReverseEntryState, ServerReverseTracker};
    use crate::config::ReverseProxyConfig;
    use crate::tlstcp;
    use crate::tunnel::client::{
        ReverseTunnel, connect_tcp_tunnel, run_dialback_reverse_tunnels_with_timeouts,
    };
    use crate::tunnel::{
        CTRL_OPEN_REVERSE, CTRL_PONG, CTRL_SESSION_READY, ControlReply, OpenTunnel,
    };

    struct TestCerts {
        dir: PathBuf,
        cert: PathBuf,
        key: PathBuf,
    }

    impl TestCerts {
        fn generate() -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let id = SEQ.fetch_add(1, Ordering::Relaxed);
            let dir =
                std::env::temp_dir().join(format!("stunnel-test-{}-{id}", std::process::id()));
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
        async fn start(timeouts: ControlTimeouts) -> Self {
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
                            let _ = handle_standalone_tunnel_with_timeouts(
                                tun, sessions, tracker, timeouts,
                            )
                            .await;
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
                if sessions.standby_len() == expected {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("timed out waiting for standby pool count");
    }

    fn duplex_tunnel() -> (
        Tunnel<tokio::io::WriteHalf<DuplexStream>, tokio::io::ReadHalf<DuplexStream>>,
        DuplexStream,
    ) {
        let (a, b) = duplex(64);
        let (r, w) = tokio::io::split(a);
        (Tunnel::new(w, r), b)
    }

    #[tokio::test]
    async fn pending_reverse_attaches_and_clears_per_session() {
        let sessions = ReverseSessions::new();
        let session_a = sessions.begin_session().unwrap();
        let session_b = sessions.begin_session().unwrap();

        let (tok_a1, rx_a1) = session_a.allocate().unwrap().unwrap();
        let (_tok_a2, rx_a2) = session_a.allocate().unwrap().unwrap();
        let (tok_b1, rx_b1) = session_b.allocate().unwrap().unwrap();
        assert_eq!(sessions.pending_len(), 3);

        // Session B cannot remove Session A's token.
        assert!(!session_b.remove(tok_a1));
        assert_eq!(sessions.pending_len(), 3);

        // Unknown token is rejected.
        let (tun_unknown, _peer) = duplex_tunnel();
        assert!(!sessions.attach(ReverseToken::from_bytes([0xAB; 16]), tun_unknown));

        // Attaching tok_a1 delivers the tunnel and decrements count.
        let (tun_a1, mut peer_a1) = duplex_tunnel();
        assert!(sessions.attach(tok_a1, tun_a1));
        assert_eq!(sessions.pending_len(), 2);

        let mut received = rx_a1.await.unwrap();
        peer_a1.write_all(b"ok").await.unwrap();
        let mut buf = [0u8; 2];
        received.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ok");

        // Duplicate attach fails.
        let (tun_dup, _peer) = duplex_tunnel();
        assert!(!sessions.attach(tok_a1, tun_dup));

        // Dropping session A clears tok_a2 immediately without touching session B.
        drop(session_a);
        assert!(rx_a2.await.is_err());
        assert_eq!(sessions.pending_len(), 1);

        let (tun_b1, _peer) = duplex_tunnel();
        assert!(sessions.attach(tok_b1, tun_b1));
        assert!(rx_b1.await.is_ok());
        assert_eq!(sessions.pending_len(), 0);
    }

    #[test]
    fn pending_reverse_enforces_per_session_limit() {
        let sessions: ReverseSessions<
            tokio::io::WriteHalf<DuplexStream>,
            tokio::io::ReadHalf<DuplexStream>,
        > = ReverseSessions::new();
        let session_a = sessions.begin_session().unwrap();
        let session_b = sessions.begin_session().unwrap();

        let mut tokens = Vec::with_capacity(MAX_PENDING_PER_SESSION);
        let mut receivers = Vec::with_capacity(MAX_PENDING_PER_SESSION);
        for _ in 0..MAX_PENDING_PER_SESSION {
            let (token, rx) = session_a.allocate().unwrap().unwrap();
            tokens.push(token);
            receivers.push(rx);
        }

        // Session A is at capacity, while Session B can still allocate.
        assert!(session_a.allocate().unwrap().is_none());
        assert!(session_b.allocate().unwrap().is_some());

        // Removing one entry frees a slot for Session A.
        assert!(session_a.remove(tokens[0]));
        assert!(session_a.allocate().unwrap().is_some());
    }

    #[tokio::test]
    async fn reverse_sessions_standby_fifo_cap_guard_and_cleanup() {
        let sessions: ReverseSessions<
            tokio::io::WriteHalf<DuplexStream>,
            tokio::io::ReadHalf<DuplexStream>,
        > = ReverseSessions::new();
        let session_a = sessions.begin_session().unwrap();
        let session_b = sessions.begin_session().unwrap();

        // Unknown session token is rejected.
        assert!(
            sessions
                .register_standby(ReverseToken::from_bytes([0xCD; 16]))
                .is_none()
        );

        // Register 3 standby slots in session A and 1 in session B.
        let (g1, mut rx1) = sessions.register_standby(session_a.token()).unwrap();
        let (g2, rx2) = sessions.register_standby(session_a.token()).unwrap();
        let (g3, rx3) = sessions.register_standby(session_a.token()).unwrap();
        let (_gb, rx_b) = sessions.register_standby(session_b.token()).unwrap();
        assert_eq!(sessions.standby_len(), 4);

        // Dropping an armed guard removes its slot from the queue.
        drop(g2);
        assert!(rx2.await.is_err());
        assert_eq!(sessions.standby_len(), 3);

        // Popping follows FIFO order: slot 1 comes out before slot 3.
        let tx1 = session_a.pop_standby().unwrap();
        g1.defuse();
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let probe_addr = probe.local_addr().unwrap();
        let (client_stream, _accept) = tokio::join!(TcpStream::connect(probe_addr), probe.accept());
        tx1.send(StandbyJob {
            stream: client_stream.unwrap(),
            target: "127.0.0.1:1".into(),
        })
        .unwrap();
        assert_eq!(rx1.try_recv().unwrap().target, "127.0.0.1:1");
        assert_eq!(sessions.standby_len(), 2);

        // Dropping session A closes remaining slot 3 without touching session B.
        drop(session_a);
        assert!(rx3.await.is_err());
        drop(g3);
        assert_eq!(sessions.standby_len(), 1);

        // Fill session B up to MAX_REVERSE_POOL_SIZE and verify cap.
        let mut guards = Vec::new();
        let mut rxs = Vec::new();
        for _ in 1..MAX_REVERSE_POOL_SIZE {
            let (g, rx) = sessions.register_standby(session_b.token()).unwrap();
            guards.push(g);
            rxs.push(rx);
        }
        assert!(sessions.register_standby(session_b.token()).is_none());
        assert_eq!(sessions.standby_len(), MAX_REVERSE_POOL_SIZE);

        drop(guards);
        assert_eq!(sessions.standby_len(), 1);
        drop(session_b);
        assert!(rx_b.await.is_err());
        assert_eq!(sessions.standby_len(), 0);
    }

    #[tokio::test]
    async fn tlstcp_reverse_proxy_multiple_listeners_concurrent_and_both_directions() {
        let timeouts = ControlTimeouts::default();
        let server = TestServer::start(timeouts).await;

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
            let _ = run_dialback_reverse_tunnels_with_timeouts(
                connector,
                &reverse_tunnels,
                &tracker_clone,
                0,
                timeouts,
            )
            .await;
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
        assert_eq!(server.sessions.pending_len(), 0);
        assert_eq!(server.sessions.standby_len(), 0);

        // Forward TCP proxy continues to work on the exact same tlstcp server.
        let (_bind, mut fwd_tun) =
            connect_tcp_tunnel(server.connector.clone(), &echo_addr.to_string())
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
        // Use a long attach timeout to prove fast-fail comes from CTRL_OPEN_REJECT,
        // not from waiting out the attach timeout.
        let timeouts = ControlTimeouts {
            ping_interval: Duration::from_secs(15),
            read_timeout: Duration::from_secs(45),
            io_timeout: Duration::from_secs(5),
            attach_timeout: Duration::from_secs(5),
            standby_retry_delay: Duration::from_millis(50),
        };
        let server = TestServer::start(timeouts).await;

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
            let _ = run_dialback_reverse_tunnels_with_timeouts(
                connector,
                &reverse_tunnels,
                &tracker_clone,
                0,
                timeouts,
            )
            .await;
        });

        let rev_addr = wait_for_bound(&client_tracker, 1).await[0];
        let started = Instant::now();
        let mut ext = TcpStream::connect(rev_addr).await.unwrap();
        let mut buf = [0u8; 16];
        let read = ext.read(&mut buf).await;
        assert!(matches!(read, Ok(0) | Err(_)));
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "expected fast reject, took {:?}",
            started.elapsed()
        );
        assert_eq!(server.sessions.pending_len(), 0);

        client_task.abort();
    }

    #[tokio::test]
    async fn tlstcp_reverse_proxy_keepalive_survives_idle_and_dead_peer_releases_port() {
        let timeouts = ControlTimeouts {
            ping_interval: Duration::from_millis(30),
            read_timeout: Duration::from_millis(120),
            io_timeout: Duration::from_millis(200),
            attach_timeout: Duration::from_millis(500),
            standby_retry_delay: Duration::from_millis(50),
        };
        let server = TestServer::start(timeouts).await;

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

        let entries = vec![ReverseProxyConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            target: backend_addr,
        }];
        let reverse_tunnels = vec![ReverseTunnel {
            listen: entries[0].listen,
            target: entries[0].target,
        }];
        let client_tracker = ClientReverseTracker::new(&entries);

        let connector = server.connector.clone();
        let tracker_clone = client_tracker.clone();
        let client_task = tokio::spawn(async move {
            let _ = run_dialback_reverse_tunnels_with_timeouts(
                connector,
                &reverse_tunnels,
                &tracker_clone,
                0,
                timeouts,
            )
            .await;
        });

        let rev_addr = wait_for_bound(&client_tracker, 1).await[0];

        // Stay idle well past read_timeout (120ms): ping/pong keeps the session alive.
        tokio::time::sleep(Duration::from_millis(280)).await;
        let mut ext = TcpStream::connect(rev_addr).await.unwrap();
        let mut data = Vec::new();
        ext.read_to_end(&mut data).await.unwrap();
        assert_eq!(&data, b"alive");

        client_task.abort();
        wait_for_server_listeners(&server.reverse_tracker, 0).await;

        // Now open a silent control connection that registers a port and never pings.
        let mut silent_ctrl = server.connector.clone().open_tunnel().await.unwrap();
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
        wait_for_server_listeners(&server.reverse_tracker, 1).await;

        // Server should time out the silent control session and release the bound port.
        wait_for_server_listeners(&server.reverse_tracker, 0).await;
        let rebound = TcpListener::bind(bound_addr).await;
        assert!(rebound.is_ok(), "server did not release {bound_addr}");

        backend_task.abort();
    }

    #[tokio::test]
    async fn tlstcp_reverse_proxy_attach_timeout_cleans_up_pending() {
        let timeouts = ControlTimeouts {
            ping_interval: Duration::from_millis(40),
            read_timeout: Duration::from_millis(500),
            io_timeout: Duration::from_millis(200),
            attach_timeout: Duration::from_millis(100),
            standby_retry_delay: Duration::from_millis(50),
        };
        let server = TestServer::start(timeouts).await;

        // Raw control peer: registers, reads CTRL_OPEN_REVERSE, never dials back.
        let mut ctrl = server.connector.clone().open_tunnel().await.unwrap();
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

        // Server sends CTRL_OPEN_REVERSE on the control connection.
        assert_eq!(ctrl.read_u8().await.unwrap(), CTRL_OPEN_REVERSE);
        let _token = ctrl.read_reverse_token().await.unwrap();
        assert_eq!(ctrl.read_str8().await.unwrap(), "127.0.0.1:9");

        // External connection closes once attach_timeout expires, cleaning pending map.
        let mut buf = [0u8; 8];
        let read = tokio::time::timeout(Duration::from_secs(1), ext.read(&mut buf))
            .await
            .expect("external stream did not close on attach timeout");
        assert!(matches!(read, Ok(0) | Err(_)));
        assert_eq!(server.sessions.pending_len(), 0);

        // Control connection itself remains healthy (ping/pong still works).
        ctrl.send_ping().await.unwrap();
        assert_eq!(ctrl.read_u8().await.unwrap(), CTRL_PONG);
    }

    #[tokio::test]
    async fn tlstcp_reverse_proxy_reconnect_rebinds_same_port() {
        let timeouts = ControlTimeouts::default();
        let server = TestServer::start(timeouts).await;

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
                let _ = run_dialback_reverse_tunnels_with_timeouts(
                    connector, &tunnels, &tracker, 0, timeouts,
                )
                .await;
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
                let _ = run_dialback_reverse_tunnels_with_timeouts(
                    connector, &tunnels, &tracker, 0, timeouts,
                )
                .await;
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
        let timeouts = ControlTimeouts::default();
        let server = TestServer::start(timeouts).await;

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
            let _ = run_dialback_reverse_tunnels_with_timeouts(
                connector,
                &reverse_tunnels,
                &tracker_clone,
                2,
                timeouts,
            )
            .await;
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
        assert_eq!(server.sessions.pending_len(), 0);

        client_task.abort();
        wait_for_standby(&server.sessions, 0).await;
        echo_task.abort();
    }

    #[tokio::test]
    async fn tlstcp_reverse_pool_keepalive_and_inflight_ping_on_activation() {
        let timeouts = ControlTimeouts {
            ping_interval: Duration::from_millis(25),
            read_timeout: Duration::from_millis(120),
            io_timeout: Duration::from_millis(200),
            attach_timeout: Duration::from_millis(500),
            standby_retry_delay: Duration::from_millis(30),
        };
        let server = TestServer::start(timeouts).await;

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

        let entries = vec![ReverseProxyConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            target: backend_addr,
        }];
        let reverse_tunnels = vec![ReverseTunnel {
            listen: entries[0].listen,
            target: entries[0].target,
        }];
        let client_tracker = ClientReverseTracker::new(&entries);

        let connector = server.connector.clone();
        let tracker_clone = client_tracker.clone();
        let client_task = tokio::spawn(async move {
            let _ = run_dialback_reverse_tunnels_with_timeouts(
                connector,
                &reverse_tunnels,
                &tracker_clone,
                2,
                timeouts,
            )
            .await;
        });

        let rev_addr = wait_for_bound(&client_tracker, 1).await[0];
        wait_for_standby(&server.sessions, 2).await;

        // Stay idle well past read_timeout (120ms): standby ping/pong keeps both alive.
        tokio::time::sleep(Duration::from_millis(260)).await;
        assert_eq!(server.sessions.standby_len(), 2);

        let mut ext = TcpStream::connect(rev_addr).await.unwrap();
        let mut resp = Vec::new();
        ext.read_to_end(&mut resp).await.unwrap();
        assert_eq!(&resp, b"warm");

        client_task.abort();
        wait_for_standby(&server.sessions, 0).await;
        wait_for_server_listeners(&server.reverse_tracker, 0).await;

        // Explicitly exercise an in-flight CTRL_PING racing with activation:
        // raw standby registers, server claims it, raw standby sends CTRL_PING
        // before CTRL_ACK, and data still relays cleanly.
        let mut ctrl = server.connector.clone().open_tunnel().await.unwrap();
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

        let mut standby = server.connector.clone().open_tunnel().await.unwrap();
        standby.send_reverse_standby(session_token).await.unwrap();
        wait_for_standby(&server.sessions, 1).await;

        let mut ext = TcpStream::connect(bound_addr).await.unwrap();
        assert_eq!(standby.read_u8().await.unwrap(), TYPE_TCP_REV);
        assert_eq!(standby.read_str8().await.unwrap(), backend_addr.to_string());

        // Simulate a CTRL_PING that was already in flight from the client before
        // it saw TYPE_TCP_REV, followed immediately by CTRL_ACK + payload.
        standby.send_ping().await.unwrap();
        standby.send_standby_ack().await.unwrap();
        standby.write_all(b"after-ping").await.unwrap();
        standby.shutdown().await.unwrap();

        let mut out = Vec::new();
        ext.read_to_end(&mut out).await.unwrap();
        assert_eq!(&out, b"after-ping");

        backend_task.abort();
    }

    #[tokio::test]
    async fn tlstcp_reverse_pool_rejects_unreachable_target_and_replenishes() {
        let timeouts = ControlTimeouts {
            ping_interval: Duration::from_secs(15),
            read_timeout: Duration::from_secs(45),
            io_timeout: Duration::from_secs(5),
            attach_timeout: Duration::from_secs(5),
            standby_retry_delay: Duration::from_millis(50),
        };
        let server = TestServer::start(timeouts).await;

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
            let _ = run_dialback_reverse_tunnels_with_timeouts(
                connector,
                &reverse_tunnels,
                &tracker_clone,
                2,
                timeouts,
            )
            .await;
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
        let timeouts = ControlTimeouts::default();
        let server = TestServer::start(timeouts).await;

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
            let _ = run_dialback_reverse_tunnels_with_timeouts(
                connector,
                &reverse_tunnels,
                &tracker_clone,
                3,
                timeouts,
            )
            .await;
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
}
