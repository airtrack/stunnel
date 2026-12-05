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
use crate::tunnel::{
    AcceptTunnel, AsyncReadDatagramExt, AsyncWriteDatagramExt, CTRL_ACK, CTRL_ERR,
    CTRL_OPEN_REJECT, CTRL_PING, CTRL_REGISTER_REVERSE, CTRL_REGISTER_REVERSE_END, ControlTimeouts,
    MAX_REVERSE_POOL_SIZE, OpenTunnel, ReverseToken, TYPE_CONTROL, TYPE_TCP_FWD, TYPE_TCP_REV,
    TYPE_TCP_REV_ATTACH, TYPE_TCP_REV_STANDBY, TYPE_UDP_FWD, Tunnel,
};

const MAX_PENDING_PER_SESSION: usize = 256;

type PendingAttach<S, R> = (ReverseToken, oneshot::Receiver<Tunnel<S, R>>);

struct PendingEntry<S, R> {
    session_id: u64,
    tx: oneshot::Sender<Tunnel<S, R>>,
}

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

    pub fn pending_count(&self) -> usize {
        self.state.lock().unwrap().entries.len()
    }

    pub fn standby_count(&self) -> usize {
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
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
    use tokio::sync::oneshot::error::TryRecvError;

    use super::*;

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
        assert_eq!(sessions.pending_count(), 3);

        // Session B cannot remove Session A's token.
        assert!(!session_b.remove(tok_a1));
        assert_eq!(sessions.pending_count(), 3);

        // Unknown token is rejected.
        let (tun_unknown, _peer) = duplex_tunnel();
        assert!(!sessions.attach(ReverseToken::from_bytes([0xAB; 16]), tun_unknown));

        // Attaching tok_a1 delivers the tunnel and decrements count.
        let (tun_a1, mut peer_a1) = duplex_tunnel();
        assert!(sessions.attach(tok_a1, tun_a1));
        assert_eq!(sessions.pending_count(), 2);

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
        assert_eq!(sessions.pending_count(), 1);

        let (tun_b1, _peer) = duplex_tunnel();
        assert!(sessions.attach(tok_b1, tun_b1));
        assert!(rx_b1.await.is_ok());
        assert_eq!(sessions.pending_count(), 0);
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

    #[test]
    fn reverse_sessions_standby_fifo_cap_guard_and_cleanup() {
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
        let (g2, mut rx2) = sessions.register_standby(session_a.token()).unwrap();
        let (g3, mut rx3) = sessions.register_standby(session_a.token()).unwrap();
        let (_gb, mut rx_b) = sessions.register_standby(session_b.token()).unwrap();
        assert_eq!(sessions.standby_count(), 4);

        // Dropping an armed guard removes its slot from the queue.
        drop(g2);
        assert!(matches!(rx2.try_recv(), Err(TryRecvError::Closed)));
        assert_eq!(sessions.standby_count(), 3);

        // Popping follows FIFO order: slot 1 comes out while slot 3 stays queued.
        let tx1 = session_a.pop_standby().unwrap();
        g1.defuse();
        drop(tx1);
        assert!(matches!(rx1.try_recv(), Err(TryRecvError::Closed)));
        assert!(matches!(rx3.try_recv(), Err(TryRecvError::Empty)));
        assert_eq!(sessions.standby_count(), 2);

        // Dropping session A closes remaining slot 3 without touching session B.
        drop(session_a);
        assert!(matches!(rx3.try_recv(), Err(TryRecvError::Closed)));
        drop(g3);
        assert_eq!(sessions.standby_count(), 1);

        // Fill session B up to MAX_REVERSE_POOL_SIZE and verify cap.
        let mut guards = Vec::new();
        let mut rxs = Vec::new();
        for _ in 1..MAX_REVERSE_POOL_SIZE {
            let (g, rx) = sessions.register_standby(session_b.token()).unwrap();
            guards.push(g);
            rxs.push(rx);
        }
        assert!(sessions.register_standby(session_b.token()).is_none());
        assert_eq!(sessions.standby_count(), MAX_REVERSE_POOL_SIZE);

        drop(guards);
        assert_eq!(sessions.standby_count(), 1);
        drop(session_b);
        assert!(matches!(rx_b.try_recv(), Err(TryRecvError::Closed)));
        assert_eq!(sessions.standby_count(), 0);
    }
}
