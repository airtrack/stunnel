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
