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

pub type TlsStream = tokio_rustls::TlsStream<TcpStream>;
pub type TlsReadStream = ReadHalf<TlsStream>;
pub type TlsWriteStream = WriteHalf<TlsStream>;
pub type TlsTunnel = Tunnel<TlsWriteStream, TlsReadStream>;

pub fn split(stream: TlsStream) -> (TlsReadStream, TlsWriteStream) {
    io::split(stream)
}
