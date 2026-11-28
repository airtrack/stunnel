use std::process::ExitCode;

use clap::Parser;
use log::{error, info};
use quinn::Connection;
use stunnel::{
    admin::{self, AdminState, ServerReverseTracker},
    build_info,
    config::{self, QuicBackend, ServerConfig},
    metrics::{Transport, record_transport_error, track_transport_connection},
    print_version, quic,
    telemetry::Telemetry,
    tlstcp,
    tunnel::server::{handle_all_kinds_tunnels, handle_forward_tunnel},
    version,
};

async fn tlstcp_server(config: ServerConfig) -> std::io::Result<()> {
    let tlstcp_config = tlstcp::server::Config {
        addr: config.listen,
        cert: config.cert,
        priv_key: config.priv_key,
    };
    let acceptor = tlstcp::server::new(&tlstcp_config).await?;

    loop {
        let accepting = acceptor.accept().await?;

        tokio::spawn(async move {
            match accepting.accept().await {
                Ok(conn) => {
                    let _guard = track_transport_connection(Transport::TlsTcp);

                    let (mut reader, mut writer) = tlstcp::split(conn);
                    handle_forward_tunnel(&mut writer, &mut reader)
                        .await
                        .inspect_err(|error| {
                            error!("handle tlstcp stream error: {error}");
                        })
                        .ok();
                }
                Err(_) => {
                    record_transport_error(Transport::TlsTcp);
                }
            }
        });
    }
}

async fn quinn_server(
    config: ServerConfig,
    reverse_tracker: ServerReverseTracker,
) -> std::io::Result<()> {
    let quic_config = quic::Config {
        addr: config.listen,
        cert: config.cert,
        priv_key: config.priv_key,
        transport: config.quic.transport,
    };
    let endpoint = quic::quinn::server::new(&quic_config)?;

    loop {
        let incoming = endpoint
            .accept()
            .await
            .ok_or(std::io::Error::other("endpoint closed"))?;
        let reverse_tracker = reverse_tracker.clone();

        tokio::spawn(async move {
            match incoming.await {
                Ok(conn) => {
                    let _guard = track_transport_connection(Transport::Quinn);

                    handle_quinn_conn(conn, reverse_tracker)
                        .await
                        .inspect_err(|error| {
                            error!("handle quic conn error: {error}");
                        })
                        .ok();
                }
                Err(_) => {
                    record_transport_error(Transport::Quinn);
                }
            }
        });
    }
}

async fn handle_quinn_conn(
    conn: Connection,
    reverse_tracker: ServerReverseTracker,
) -> std::io::Result<()> {
    handle_all_kinds_tunnels(conn.clone(), conn, reverse_tracker).await
}

async fn s2n_server(
    config: ServerConfig,
    reverse_tracker: ServerReverseTracker,
) -> std::io::Result<()> {
    let quic_config = quic::Config {
        addr: config.listen,
        cert: config.cert,
        priv_key: config.priv_key,
        transport: config.quic.transport,
    };
    let mut endpoint = quic::s2n_quic::server::new(&quic_config)?;

    loop {
        let conn = endpoint
            .accept()
            .await
            .ok_or(std::io::Error::other("endpoint closed"))?;
        let reverse_tracker = reverse_tracker.clone();

        tokio::spawn(async move {
            let _guard = track_transport_connection(Transport::S2nQuic);

            handle_s2n_conn(conn, reverse_tracker)
                .await
                .inspect_err(|error| {
                    error!("handle quic conn error: {error}");
                })
                .ok();
        });
    }
}

async fn handle_s2n_conn(
    conn: s2n_quic::Connection,
    reverse_tracker: ServerReverseTracker,
) -> std::io::Result<()> {
    let (conn, acceptor) = conn.split();
    handle_all_kinds_tunnels(conn, acceptor, reverse_tracker).await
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
        help = "Path to the server config file"
    )]
    config: Option<String>,
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = Args::parse();
    if args.version {
        print_version("stunnel_server");
        return ExitCode::SUCCESS;
    }

    env_logger::builder()
        .format_timestamp(None)
        .filter_level(log::LevelFilter::Info)
        .parse_default_env()
        .init();
    info!("starting up");

    let config_path = args.config.unwrap();
    let config = match config::load_server(config_path) {
        Ok(config) => config,
        Err(error) => {
            error!("failed to load server config: {error}");
            return ExitCode::FAILURE;
        }
    };

    let server_version = version("stunnel_server");
    let telemetry = match Telemetry::init(&config.otel, &server_version) {
        Ok(telemetry) => telemetry,
        Err(error) => {
            error!("failed to start metrics: {error}");
            return ExitCode::FAILURE;
        }
    };

    let reverse_tracker = match config.admin.listen {
        Some(admin_addr) => {
            let reverse = ServerReverseTracker::new();
            let state = AdminState::server(
                &config,
                server_version,
                build_info(),
                telemetry.meta().clone(),
                reverse.clone(),
            );
            if let Err(error) = admin::start(admin_addr, state).await {
                error!("failed to bind admin listener {admin_addr}: {error}");
                return ExitCode::FAILURE;
            }
            reverse
        }
        None => ServerReverseTracker::disabled(),
    };

    let t = tlstcp_server(config.clone());
    let result = match config.quic.server_type {
        QuicBackend::S2nQuic => {
            futures::try_join!(t, s2n_server(config, reverse_tracker)).map(|_| ())
        }
        QuicBackend::Quinn => {
            futures::try_join!(t, quinn_server(config, reverse_tracker)).map(|_| ())
        }
    };

    if let Err(error) = result {
        error!("stunnel server error: {error}");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}
