use serde::{Deserialize, Serialize};
use tokio::{
    io::{self, ReadHalf, WriteHalf},
    net::TcpStream,
};

use crate::tunnel::Tunnel;

pub mod client;
pub mod server;
mod transport;

pub use client::Connector;
pub use server::Acceptor;

/// Maximum pre-warmed standby reverse connections accepted per control session.
pub const MAX_REVERSE_POOL_SIZE: usize = 64;

#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default)]
pub struct TlsTcpConfig {
    pub reverse_pool_size: usize,
}

pub type TlsStream = tokio_rustls::TlsStream<TcpStream>;
pub type TlsReadStream = ReadHalf<TlsStream>;
pub type TlsWriteStream = WriteHalf<TlsStream>;
pub type TlsTunnel = Tunnel<TlsWriteStream, TlsReadStream>;

pub fn split(stream: TlsStream) -> (TlsReadStream, TlsWriteStream) {
    io::split(stream)
}
