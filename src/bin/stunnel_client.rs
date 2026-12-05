use std::{process::ExitCode, time::Duration};

use clap::Parser;
use log::{error, info};
use stunnel::{
    admin::{self, AdminState, ClientReverseTracker, QuicConnectionTracker},
    build_info,
    config::{self, ClientConfig, ReverseProxyConfig, TunnelType},
    metrics::{Transport, record_transport_error, track_transport_connection},
    print_version, proxy, quic,
    telemetry::Telemetry,
    tlstcp,
    tunnel::{
        AcceptTunnel, OpenTunnel,
        client::{ReverseTunnel, run_dialback_reverse_tunnels},
    },
    version,
};
use tokio::net::TcpListener;

const RECONNECT_DELAY: Duration = Duration::from_secs(1);

struct QuicRuntime {
    http_listener: TcpListener,
    socks5_listener: TcpListener,
    reverse_tunnels: Vec<ReverseTunnel>,
    quic_tracker: QuicConnectionTracker,
    reverse_tracker: ClientReverseTracker,
}

impl QuicRuntime {
    fn new(
        http_listener: TcpListener,
        socks5_listener: TcpListener,
        reverse_proxy: &[ReverseProxyConfig],
        quic_tracker: QuicConnectionTracker,
        reverse_tracker: ClientReverseTracker,
    ) -> Self {
        let reverse_tunnels = reverse_proxy
            .iter()
            .map(|entry| ReverseTunnel {
                listen: entry.listen,
                target: entry.target,
            })
            .collect();
        Self {
            http_listener,
            socks5_listener,
            reverse_tunnels,
            quic_tracker,
            reverse_tracker,
        }
    }

    async fn run_session<O, A, D>(&self, transport: Transport, id: D, opener: O, acceptor: A)
    where
        O: OpenTunnel,
        A: AcceptTunnel,
        D: std::fmt::Display + Copy + Send + 'static,
    {
        let guard = track_transport_connection(transport);
        self.quic_tracker.on_connected(id);

        let disconnect_error = match proxy::run_all_kinds_tunnels(
            opener,
            acceptor,
            &self.reverse_tunnels,
            &self.reverse_tracker,
            &self.http_listener,
            &self.socks5_listener,
            id,
        )
        .await
        {
            Ok(()) => None,
            Err(error) => {
                error!("quic connection {id} broken: {error}");
                Some(error.to_string())
            }
        };

        drop(guard);
        self.quic_tracker.on_disconnected(disconnect_error);
        self.reverse_tracker.on_disconnected();
    }

    async fn record_error(&self, transport: Transport, label: &str, error: impl std::fmt::Display) {
        let message = error.to_string();
        record_transport_error(transport);
        self.quic_tracker.on_disconnected(Some(message.clone()));
        error!("{label}: {message}");
        tokio::time::sleep(RECONNECT_DELAY).await;
    }
}

async fn tlstcp_client(
    config: ClientConfig,
    http_listener: TcpListener,
    socks5_listener: TcpListener,
    reverse_tracker: ClientReverseTracker,
) -> std::io::Result<()> {
    let tlstcp_config = tlstcp::client::Config {
        server_addr: config.server_addr,
        server_name: config.server_name,
        cert: config.server_cert,
        priv_key: config.private_key,
    };
    let reverse_tunnels: Vec<ReverseTunnel> = config
        .reverse_proxy
        .iter()
        .map(|entry| ReverseTunnel {
            listen: entry.listen,
            target: entry.target,
        })
        .collect();

    let connector = tlstcp::client::new(&tlstcp_config)?;
    let h = proxy::accept_http_tunnels(&http_listener, &connector, "tlstcp");
    let s = proxy::accept_socks5_tunnels(&socks5_listener, &connector, "tlstcp");
    let r = run_tlstcp_reverse(
        connector.clone(),
        &reverse_tunnels,
        &reverse_tracker,
        config.tlstcp.reverse_pool_size,
    );

    futures::try_join!(h, s, r).map(|_| ())
}

async fn run_tlstcp_reverse(
    connector: tlstcp::Connector,
    reverse_tunnels: &[ReverseTunnel],
    reverse_tracker: &ClientReverseTracker,
    pool_size: usize,
) -> std::io::Result<()> {
    if reverse_tunnels.is_empty() {
        return std::future::pending().await;
    }

    loop {
        if let Err(error) = run_dialback_reverse_tunnels(
            connector.clone(),
            reverse_tunnels,
            reverse_tracker,
            pool_size,
        )
        .await
        {
            error!("tlstcp reverse control connection broken: {error}");
        }
        reverse_tracker.on_disconnected();
        tokio::time::sleep(RECONNECT_DELAY).await;
    }
}

async fn quinn_client(config: ClientConfig, rt: QuicRuntime) -> std::io::Result<()> {
    let client_config = quic_client_config(&config);

    loop {
        rt.quic_tracker.begin_attempt();
        let endpoint = quic::quinn::client::new(&client_config)?;
        let conn = endpoint
            .connect(config.server_addr, &config.server_name)
            .map_err(std::io::Error::other)?;

        match conn.await {
            Ok(conn) => {
                let id = conn.stable_id();
                rt.run_session(Transport::Quinn, id, conn.clone(), conn)
                    .await;
            }
            Err(error) => {
                rt.record_error(Transport::Quinn, "quic connect error", error)
                    .await
            }
        }
    }
}

async fn s2n_client(config: ClientConfig, rt: QuicRuntime) -> std::io::Result<()> {
    let client_config = quic_client_config(&config);
    let endpoint = quic::s2n_quic::client::new(&client_config)?;

    loop {
        rt.quic_tracker.begin_attempt();
        let connect = s2n_quic::client::Connect::new(config.server_addr)
            .with_server_name(config.server_name.clone());

        match endpoint.connect(connect).await {
            Ok(mut conn) => match conn.keep_alive(true) {
                Ok(()) => {
                    let id = conn.id();
                    let (opener, acceptor) = conn.split();
                    rt.run_session(Transport::S2nQuic, id, opener, acceptor)
                        .await;
                }
                Err(error) => {
                    rt.record_error(Transport::S2nQuic, "quic keep_alive error", error)
                        .await
                }
            },
            Err(error) => {
                rt.record_error(Transport::S2nQuic, "quic connect error", error)
                    .await
            }
        }
    }
}

fn quic_client_config(config: &ClientConfig) -> quic::Config {
    quic::Config {
        addr: "0.0.0.0:0".parse().unwrap(),
        cert: config.server_cert.clone(),
        priv_key: config.private_key.clone(),
        transport: config.quic,
    }
}

#[derive(Parser)]
#[command(disable_version_flag = true)]
struct Args {
    #[arg(long, help = "Print version and build information")]
    version: bool,

    #[arg(
        long,
        value_name = "FILE",
        required_unless_present = "version",
        help = "Path to the client config file"
    )]
    config: Option<String>,
}

fn init_log(_config: &ClientConfig) {
    #[cfg(target_os = "macos")]
    if _config.macos_logging.enable {
        oslog::OsLogger::new(&_config.macos_logging.subsystem)
            .level_filter(log::LevelFilter::Info)
            .category_level_filter("", log::LevelFilter::Info)
            .init()
            .unwrap();
        return;
    }

    env_logger::builder()
        .format_timestamp(None)
        .filter_level(log::LevelFilter::Info)
        .parse_default_env()
        .init();
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = Args::parse();
    if args.version {
        print_version("stunnel_client");
        return ExitCode::SUCCESS;
    }

    let config_path = args.config.unwrap();
    let config = match config::load_client(config_path) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("failed to load client config: {error}");
            return ExitCode::FAILURE;
        }
    };

    init_log(&config);
    info!("starting up");

    let socks5_listener = match TcpListener::bind(&config.socks5_listen).await {
        Ok(listener) => listener,
        Err(error) => {
            error!(
                "failed to bind socks5 listener {}: {error}",
                config.socks5_listen
            );
            return ExitCode::FAILURE;
        }
    };
    let http_listener = match TcpListener::bind(&config.http_listen).await {
        Ok(listener) => listener,
        Err(error) => {
            error!(
                "failed to bind http listener {}: {error}",
                config.http_listen
            );
            return ExitCode::FAILURE;
        }
    };

    let client_version = version("stunnel_client");
    let telemetry = match Telemetry::init(&config.otel, &client_version) {
        Ok(telemetry) => telemetry,
        Err(error) => {
            error!("failed to start metrics: {error}");
            return ExitCode::FAILURE;
        }
    };

    let (quic_tracker, reverse_tracker) = match config.admin.listen {
        Some(admin_addr) => {
            let quic = config
                .tunnel_type
                .quic_backend()
                .map_or_else(QuicConnectionTracker::disabled, QuicConnectionTracker::new);
            let reverse = ClientReverseTracker::new(&config.reverse_proxy);
            let state = AdminState::client(
                &config,
                client_version,
                build_info(),
                telemetry.meta().clone(),
                quic.clone(),
                reverse.clone(),
            );
            if let Err(error) = admin::start(admin_addr, state).await {
                error!("failed to bind admin listener {admin_addr}: {error}");
                return ExitCode::FAILURE;
            }
            (quic, reverse)
        }
        None => (
            QuicConnectionTracker::disabled(),
            ClientReverseTracker::disabled(),
        ),
    };

    let result = match config.tunnel_type {
        TunnelType::TlsTcp => {
            tlstcp_client(config, http_listener, socks5_listener, reverse_tracker).await
        }
        TunnelType::Quinn => {
            let rt = QuicRuntime::new(
                http_listener,
                socks5_listener,
                &config.reverse_proxy,
                quic_tracker,
                reverse_tracker,
            );
            quinn_client(config, rt).await
        }
        TunnelType::S2nQuic => {
            let rt = QuicRuntime::new(
                http_listener,
                socks5_listener,
                &config.reverse_proxy,
                quic_tracker,
                reverse_tracker,
            );
            s2n_client(config, rt).await
        }
    };

    if let Err(error) = result {
        error!("stunnel client error: {error}");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}
