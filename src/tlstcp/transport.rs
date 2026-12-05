use async_trait::async_trait;

use crate::metrics::{Transport, record_transport_error, track_transport_connection};
use crate::tunnel::{OpenTunnel, Tunnel};

use super::{Connector, TlsReadStream, TlsTunnel, TlsWriteStream, server::Accepting, split};

#[async_trait]
impl OpenTunnel for Connector {
    type S = TlsWriteStream;
    type R = TlsReadStream;

    async fn open_tunnel(&mut self) -> std::io::Result<Tunnel<Self::S, Self::R>> {
        let stream = self.connect().await.inspect_err(|_| {
            record_transport_error(Transport::TlsTcp);
        })?;
        let (read_half, write_half) = split(stream);
        let guard = track_transport_connection(Transport::TlsTcp);
        Ok(Tunnel::new(write_half, read_half).with_guard(guard))
    }
}

impl Accepting {
    pub async fn accept_tunnel(self) -> std::io::Result<TlsTunnel> {
        let stream = self.accept().await.inspect_err(|_| {
            record_transport_error(Transport::TlsTcp);
        })?;
        let (read_half, write_half) = split(stream);
        let guard = track_transport_connection(Transport::TlsTcp);
        Ok(Tunnel::new(write_half, read_half).with_guard(guard))
    }
}
