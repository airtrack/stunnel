//! Wire framing shared by forward, reverse, and control tunnels.

use std::net::SocketAddr;
use std::sync::OnceLock;
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::Tunnel;

// Tunnel type, the first byte of every tunnel. 0x00-0x01 are client initiated
// (forward), 0x02 is server initiated (reverse, multiplexed transports) and also
// activates a claimed standby tunnel, 0x03 is the client initiated control
// tunnel of a connection, 0x04 is a client initiated reverse data tunnel
// attaching to a pending server accept, 0x05 is a pre-warmed standby reverse
// tunnel waiting to be claimed by a control session.
pub(crate) const TYPE_UDP_FWD: u8 = 0x00;
pub(crate) const TYPE_TCP_FWD: u8 = 0x01;
pub(crate) const TYPE_TCP_REV: u8 = 0x02;
pub(crate) const TYPE_CONTROL: u8 = 0x03;
pub(crate) const TYPE_TCP_REV_ATTACH: u8 = 0x04;
pub(crate) const TYPE_TCP_REV_STANDBY: u8 = 0x05;

// Control messages, carried on a control tunnel after TYPE_CONTROL (and
// ping/pong + activation ack/err on standby tunnels).
pub(crate) const CTRL_REGISTER_REVERSE: u8 = 0x01;
// Sent by the client after all registrations. On multiplexed transports the
// server holds the control tunnel as the liveness signal; on standalone
// transports (tlstcp) the server replies with CTRL_SESSION_READY and switches
// to keepalive + reverse-open signaling.
pub(crate) const CTRL_REGISTER_REVERSE_END: u8 = 0x02;
pub(crate) const CTRL_OPEN_REVERSE: u8 = 0x03;
pub(crate) const CTRL_OPEN_REJECT: u8 = 0x04;
pub(crate) const CTRL_SESSION_READY: u8 = 0x05;
pub(crate) const CTRL_ACK: u8 = 0x10;
pub(crate) const CTRL_ERR: u8 = 0x11;
pub(crate) const CTRL_PING: u8 = 0x20;
pub(crate) const CTRL_PONG: u8 = 0x21;

pub(crate) const REVERSE_TOKEN_LEN: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct ReverseToken([u8; REVERSE_TOKEN_LEN]);

impl ReverseToken {
    pub(crate) fn random() -> std::io::Result<Self> {
        let mut bytes = [0u8; REVERSE_TOKEN_LEN];
        secure_random()
            .fill(&mut bytes)
            .map_err(|_| std::io::Error::other("failed to generate reverse token"))?;
        Ok(Self(bytes))
    }

    #[cfg(test)]
    pub(crate) const fn from_bytes(bytes: [u8; REVERSE_TOKEN_LEN]) -> Self {
        Self(bytes)
    }

    pub(crate) fn as_bytes(&self) -> &[u8; REVERSE_TOKEN_LEN] {
        &self.0
    }
}

fn secure_random() -> &'static dyn rustls::crypto::SecureRandom {
    static RANDOM: OnceLock<&'static dyn rustls::crypto::SecureRandom> = OnceLock::new();
    *RANDOM.get_or_init(|| rustls::crypto::ring::default_provider().secure_random)
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ControlTimeouts {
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

pub(crate) enum ControlReply {
    Ok(String),
    Err(String),
}

impl<S, R> Tunnel<S, R>
where
    S: AsyncWrite + Unpin,
    R: Unpin,
{
    pub(crate) async fn response(&mut self, local_addr: SocketAddr) -> std::io::Result<()> {
        let addr = local_addr.to_string();
        self.write_str8(&addr).await?;
        self.flush().await
    }

    pub(crate) async fn write_str8(&mut self, s: &str) -> std::io::Result<()> {
        let len = u8::try_from(s.len()).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "protocol string exceeds 255 bytes",
            )
        })?;
        self.write_u8(len).await?;
        self.write_all(s.as_bytes()).await?;
        Ok(())
    }

    // Registers a reverse proxy on the server: the server binds `listen` and
    // forwards each connection to the client-side `target`.
    pub(crate) async fn send_register_reverse(
        &mut self,
        listen: &str,
        target: &str,
    ) -> std::io::Result<()> {
        self.write_u8(CTRL_REGISTER_REVERSE).await?;
        self.write_str8(listen).await?;
        self.write_str8(target).await?;
        self.flush().await
    }

    // Signals the end of reverse proxy registration.
    pub(crate) async fn send_register_reverse_end(&mut self) -> std::io::Result<()> {
        self.write_u8(CTRL_REGISTER_REVERSE_END).await?;
        self.flush().await
    }

    pub(crate) async fn send_control_ack(&mut self, bind: &str) -> std::io::Result<()> {
        self.write_u8(CTRL_ACK).await?;
        self.write_str8(bind).await?;
        self.flush().await
    }

    pub(crate) async fn send_control_err(&mut self, reason: &str) -> std::io::Result<()> {
        self.write_u8(CTRL_ERR).await?;
        self.write_str8(truncate_str8(reason)).await?;
        self.flush().await
    }

    pub(crate) async fn send_session_ready(&mut self, token: ReverseToken) -> std::io::Result<()> {
        self.write_u8(CTRL_SESSION_READY).await?;
        self.write_all(token.as_bytes()).await?;
        self.flush().await
    }

    pub(crate) async fn send_open_reverse(
        &mut self,
        token: ReverseToken,
        target: &str,
    ) -> std::io::Result<()> {
        self.write_u8(CTRL_OPEN_REVERSE).await?;
        self.write_all(token.as_bytes()).await?;
        self.write_str8(target).await?;
        self.flush().await
    }

    pub(crate) async fn send_open_reject(&mut self, token: ReverseToken) -> std::io::Result<()> {
        self.write_u8(CTRL_OPEN_REJECT).await?;
        self.write_all(token.as_bytes()).await?;
        self.flush().await
    }

    pub(crate) async fn send_ping(&mut self) -> std::io::Result<()> {
        self.write_u8(CTRL_PING).await?;
        self.flush().await
    }

    pub(crate) async fn send_pong(&mut self) -> std::io::Result<()> {
        self.write_u8(CTRL_PONG).await?;
        self.flush().await
    }

    pub(crate) async fn send_reverse_attach(&mut self, token: ReverseToken) -> std::io::Result<()> {
        self.write_u8(TYPE_TCP_REV_ATTACH).await?;
        self.write_all(token.as_bytes()).await?;
        self.flush().await
    }

    pub(crate) async fn send_reverse_standby(
        &mut self,
        session_token: ReverseToken,
    ) -> std::io::Result<()> {
        self.write_u8(TYPE_TCP_REV_STANDBY).await?;
        self.write_all(session_token.as_bytes()).await?;
        self.flush().await
    }

    pub(crate) async fn send_standby_open(&mut self, target: &str) -> std::io::Result<()> {
        self.write_u8(TYPE_TCP_REV).await?;
        self.write_str8(target).await?;
        self.flush().await
    }

    pub(crate) async fn send_standby_ack(&mut self) -> std::io::Result<()> {
        self.write_u8(CTRL_ACK).await?;
        self.flush().await
    }

    pub(crate) async fn send_standby_err(&mut self) -> std::io::Result<()> {
        self.write_u8(CTRL_ERR).await?;
        self.flush().await
    }
}

impl<S, R> Tunnel<S, R>
where
    S: Unpin,
    R: AsyncRead + Unpin,
{
    pub(crate) async fn read_str8(&mut self) -> std::io::Result<String> {
        let n = self.read_u8().await? as usize;
        let mut buf = vec![0u8; n];
        self.read_exact(&mut buf)
            .await
            .map_err(std::io::Error::other)?;
        String::from_utf8(buf)
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid string"))
    }

    pub(crate) async fn read_reverse_token(&mut self) -> std::io::Result<ReverseToken> {
        let mut bytes = [0u8; REVERSE_TOKEN_LEN];
        self.read_exact(&mut bytes).await?;
        Ok(ReverseToken(bytes))
    }

    // Reads the server's reply to a control message.
    pub(crate) async fn read_control_reply(&mut self) -> std::io::Result<ControlReply> {
        match self.read_u8().await? {
            CTRL_ACK => Ok(ControlReply::Ok(self.read_str8().await?)),
            CTRL_ERR => Ok(ControlReply::Err(self.read_str8().await?)),
            typ => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("invalid control reply type: {typ}"),
            )),
        }
    }
}

fn truncate_str8(s: &str) -> &str {
    if s.len() <= u8::MAX as usize {
        return s;
    }
    let mut end = u8::MAX as usize;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[async_trait]
pub trait AsyncWriteDatagramExt: AsyncWrite {
    async fn send_datagram(&mut self, buf: &[u8], addr: SocketAddr) -> std::io::Result<usize>
    where
        Self: Unpin,
    {
        send_datagram(self, buf, addr).await
    }
}

impl<S: AsyncWrite> AsyncWriteDatagramExt for S {}

#[async_trait]
pub trait AsyncReadDatagramExt: AsyncRead {
    async fn recv_datagram(&mut self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)>
    where
        Self: Unpin,
    {
        recv_datagram(self, buf).await
    }
}

impl<R: AsyncRead> AsyncReadDatagramExt for R {}

async fn send_datagram<T>(writer: &mut T, buf: &[u8], addr: SocketAddr) -> std::io::Result<usize>
where
    T: AsyncWrite + Unpin + ?Sized,
{
    let addr = addr.to_string();
    writer.write_u8(addr.len() as u8).await?;
    writer.write_all(addr.as_bytes()).await?;
    writer.write_u16(buf.len() as u16).await?;
    writer.write_all(buf).await?;
    Ok(buf.len())
}

async fn recv_datagram<T>(reader: &mut T, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)>
where
    T: AsyncRead + Unpin + ?Sized,
{
    let n = reader.read_u8().await? as usize;
    let mut addr = vec![0u8; n];
    reader
        .read_exact(&mut addr)
        .await
        .map_err(std::io::Error::other)?;

    if let Some(addr) = std::str::from_utf8(&addr)
        .ok()
        .and_then(|addr| addr.parse::<SocketAddr>().ok())
    {
        let size = reader.read_u16().await? as usize;
        if size > buf.len() {
            Err(std::io::Error::other("recv buffer overflow"))
        } else {
            reader
                .read_exact(&mut buf[..size])
                .await
                .map_err(std::io::Error::other)?;
            Ok((size, addr))
        }
    } else {
        Err(std::io::Error::other("invalid addr"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reverse_token_random_is_distinct() {
        let a = ReverseToken::random().unwrap();
        let b = ReverseToken::random().unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn truncate_str8_respects_utf8_boundaries() {
        assert_eq!(truncate_str8("short"), "short");

        let ascii = "a".repeat(300);
        assert_eq!(truncate_str8(&ascii).len(), 255);

        // Each '中' is 3 bytes; 255 is divisible by 3 -> 85 chars.
        // Offset by 1 ASCII byte -> 254 bytes (1 + 84 * 3 = 253).
        let utf8 = format!("x{}", "中".repeat(100));
        let truncated = truncate_str8(&utf8);
        assert_eq!(truncated.len(), 253);
        assert!(truncated.is_char_boundary(truncated.len()));
    }
}
