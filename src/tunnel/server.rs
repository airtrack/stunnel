use std::{future::Future, pin::Pin};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy_bidirectional},
    net::{TcpListener, TcpStream, UdpSocket},
};

use crate::admin::{ServerReverseGuard, ServerReverseTracker};
use crate::metrics::{UdpDirection, record_reverse_registration, record_udp_datagram};

use super::{
    AcceptTunnel, AsyncReadDatagramExt, AsyncWriteDatagramExt, OpenTunnel, Tunnel,
    dialback::{self, ControlTimeouts},
    protocol::{
        CTRL_REGISTER_REVERSE, CTRL_REGISTER_REVERSE_END, TYPE_CONTROL, TYPE_TCP_FWD, TYPE_TCP_REV,
        TYPE_TCP_REV_ATTACH, TYPE_TCP_REV_STANDBY, TYPE_UDP_FWD, invalid_data,
    },
};

pub use super::dialback::ReverseSessions;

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
        typ => Err(invalid_data(format!("invalid tunnel type: {typ}"))),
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

pub(super) async fn handle_standalone_tunnel_with_timeouts<S, R>(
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
        TYPE_UDP_FWD => handle_udp_tunnel(tun).await,
        TYPE_TCP_FWD => {
            let destination = tun.read_str8().await?;
            handle_tcp_tunnel(tun, destination).await
        }
        TYPE_CONTROL => dialback::run_control(tun, sessions, reverse_tracker, timeouts).await,
        TYPE_TCP_REV_ATTACH => dialback::handle_attach(tun, sessions, timeouts).await,
        TYPE_TCP_REV_STANDBY => dialback::handle_standby(tun, sessions, timeouts).await,
        typ => Err(invalid_data(format!("invalid tunnel type: {typ}"))),
    }
}

async fn handle_tcp_tunnel<S, R>(mut tun: Tunnel<S, R>, destination: String) -> std::io::Result<()>
where
    S: AsyncWrite + Send + Unpin,
    R: AsyncRead + Send + Unpin,
{
    let mut stream = TcpStream::connect(destination).await?;
    tun.response(stream.local_addr()?).await?;
    copy_bidirectional(&mut tun, &mut stream).await?;
    Ok(())
}

async fn handle_udp_tunnel<S, R>(mut tun: Tunnel<S, R>) -> std::io::Result<()>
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
) -> std::io::Result<()>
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
    futures::try_join!(r(socket, send), w(socket, recv)).map(|_| ())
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

pub(super) async fn accept_reverse_registrations<S, R>(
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
                return Err(invalid_data(reason));
            }
        }
    }
    Ok((listeners, guards))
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
