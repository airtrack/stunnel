use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use tokio::net::TcpStream;
use tokio::sync::oneshot;

use crate::tunnel::{MAX_REVERSE_POOL_SIZE, Tunnel, protocol::ReverseToken};

pub(super) const MAX_PENDING_PER_SESSION: usize = 256;

pub(super) type PendingAttach<S, R> = (ReverseToken, oneshot::Receiver<Tunnel<S, R>>);

pub(super) struct StandbyJob {
    pub stream: TcpStream,
    pub target: String,
}

struct StandbySlot {
    id: u64,
    tx: oneshot::Sender<StandbyJob>,
}

struct SessionState {
    pending_count: usize,
    standby: VecDeque<StandbySlot>,
}

struct PendingEntry<S, R> {
    session: ReverseToken,
    tx: oneshot::Sender<Tunnel<S, R>>,
}

struct SessionsState<S, R> {
    next_standby_id: u64,
    sessions: HashMap<ReverseToken, SessionState>,
    pending: HashMap<ReverseToken, PendingEntry<S, R>>,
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
                next_standby_id: 0,
                sessions: HashMap::new(),
                pending: HashMap::new(),
            })),
        }
    }

    pub fn pending_count(&self) -> usize {
        self.state.lock().unwrap().pending.len()
    }

    pub fn standby_count(&self) -> usize {
        self.state
            .lock()
            .unwrap()
            .sessions
            .values()
            .map(|session| session.standby.len())
            .sum()
    }

    pub(super) fn begin_session(&self) -> std::io::Result<ReverseSession<S, R>> {
        let mut session_token = ReverseToken::random()?;
        let mut state = self.state.lock().unwrap();
        while state.sessions.contains_key(&session_token) {
            session_token = ReverseToken::random()?;
        }
        state.sessions.insert(
            session_token,
            SessionState {
                pending_count: 0,
                standby: VecDeque::new(),
            },
        );
        Ok(ReverseSession {
            token: session_token,
            sessions: self.clone(),
        })
    }

    pub(super) fn register_standby(
        &self,
        session_token: ReverseToken,
    ) -> Option<(StandbyGuard<S, R>, oneshot::Receiver<StandbyJob>)> {
        let mut state = self.state.lock().unwrap();
        let next_id = state.next_standby_id;
        let session = state.sessions.get_mut(&session_token)?;
        if session.standby.len() >= MAX_REVERSE_POOL_SIZE {
            return None;
        }
        let (tx, rx) = oneshot::channel();
        session.standby.push_back(StandbySlot { id: next_id, tx });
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

    pub(super) fn pop_standby(
        &self,
        session_token: ReverseToken,
    ) -> Option<oneshot::Sender<StandbyJob>> {
        let mut state = self.state.lock().unwrap();
        state
            .sessions
            .get_mut(&session_token)?
            .standby
            .pop_front()
            .map(|slot| slot.tx)
    }

    pub(super) fn remove_standby(&self, session_token: ReverseToken, standby_id: u64) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(session) = state.sessions.get_mut(&session_token) {
            session.standby.retain(|slot| slot.id != standby_id);
        }
    }

    pub(super) fn allocate(
        &self,
        session_token: ReverseToken,
    ) -> std::io::Result<Option<PendingAttach<S, R>>> {
        let mut token = ReverseToken::random()?;
        let mut state = self.state.lock().unwrap();
        let Some(session) = state.sessions.get(&session_token) else {
            return Ok(None);
        };
        if session.pending_count >= MAX_PENDING_PER_SESSION {
            return Ok(None);
        }
        while state.pending.contains_key(&token) {
            token = ReverseToken::random()?;
        }
        let (tx, rx) = oneshot::channel();
        state.pending.insert(
            token,
            PendingEntry {
                session: session_token,
                tx,
            },
        );
        state
            .sessions
            .get_mut(&session_token)
            .unwrap()
            .pending_count += 1;
        Ok(Some((token, rx)))
    }

    pub(super) fn attach(&self, token: ReverseToken, tun: Tunnel<S, R>) -> bool {
        let entry = {
            let mut state = self.state.lock().unwrap();
            let Some(entry) = state.pending.remove(&token) else {
                return false;
            };
            if let Some(session) = state.sessions.get_mut(&entry.session) {
                session.pending_count -= 1;
            }
            entry
        };
        entry.tx.send(tun).is_ok()
    }

    pub(super) fn remove(&self, session_token: ReverseToken, token: ReverseToken) -> bool {
        let removed = {
            let mut state = self.state.lock().unwrap();
            match state.pending.get(&token) {
                Some(entry) if entry.session == session_token => {
                    let entry = state.pending.remove(&token).unwrap();
                    if let Some(session) = state.sessions.get_mut(&session_token) {
                        session.pending_count -= 1;
                    }
                    Some(entry)
                }
                _ => None,
            }
        };
        removed.is_some()
    }

    fn clear_session(&self, session_token: ReverseToken) {
        let _removed = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state
                .pending
                .retain(|_, entry| entry.session != session_token);
            state.sessions.remove(&session_token)
        };
    }
}

pub(super) struct ReverseSession<S, R> {
    token: ReverseToken,
    sessions: ReverseSessions<S, R>,
}

impl<S, R> ReverseSession<S, R> {
    pub(super) fn token(&self) -> ReverseToken {
        self.token
    }

    pub(super) fn pop_standby(&self) -> Option<oneshot::Sender<StandbyJob>> {
        self.sessions.pop_standby(self.token)
    }

    pub(super) fn allocate(&self) -> std::io::Result<Option<PendingAttach<S, R>>> {
        self.sessions.allocate(self.token)
    }

    pub(super) fn remove(&self, token: ReverseToken) -> bool {
        self.sessions.remove(self.token, token)
    }
}

impl<S, R> Drop for ReverseSession<S, R> {
    fn drop(&mut self) {
        self.sessions.clear_session(self.token);
    }
}

pub(super) struct StandbyGuard<S, R> {
    session_token: ReverseToken,
    id: u64,
    sessions: ReverseSessions<S, R>,
    armed: bool,
}

impl<S, R> StandbyGuard<S, R> {
    pub(super) fn defuse(mut self) {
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
