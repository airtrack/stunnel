//! Read-only HTTP server for `/meta` and `/status`.

use std::io;
use std::net::SocketAddr;

use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use log::{info, warn};
use serde::Serialize;
use tokio::net::TcpListener;

use super::AdminState;

#[derive(Serialize)]
struct ErrorBody {
    error: &'static str,
}

pub async fn start(addr: SocketAddr, state: AdminState) -> io::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    let bound_addr = listener.local_addr().unwrap_or(addr);
    info!("admin server listening on {bound_addr}");
    tokio::spawn(serve(listener, state));
    Ok(())
}

async fn serve(listener: TcpListener, state: AdminState) {
    axum::serve(listener, router(state))
        .await
        .inspect_err(|error| {
            warn!("admin server error: {error}");
        })
        .ok();
}

fn router(state: AdminState) -> Router {
    Router::new()
        .route("/meta", get(meta))
        .route("/status", get(status))
        .fallback(not_found)
        .with_state(state)
}

async fn meta(State(state): State<AdminState>) -> Response {
    json_no_store(StatusCode::OK, state.meta())
}

async fn status(State(state): State<AdminState>) -> Response {
    json_no_store(StatusCode::OK, state.status())
}

async fn not_found() -> Response {
    json_no_store(StatusCode::NOT_FOUND, ErrorBody { error: "not found" })
}

fn json_no_store<T: Serialize>(status: StatusCode, payload: T) -> Response {
    (
        status,
        [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
        Json(payload),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use axum::body::{Body, to_bytes};
    use axum::http::{Method, Request};
    use serde_json::Value;
    use tower::ServiceExt;

    use super::*;
    use crate::admin::{ClientReverseTracker, QuicConnectionTracker, ServerReverseTracker};
    use crate::config::{
        AdminConfig, ClientConfig, QuicBackend, ReverseProxyConfig, ServerConfig, ServerQuicConfig,
        TunnelType,
    };
    use crate::quic::{CongestionControl, QuicConfig};
    use crate::telemetry::{OtelConfig, OtelMeta};
    use crate::tlstcp::TlsTcpConfig;

    async fn send(app: &Router, method: Method, uri: &str) -> (StatusCode, Vec<u8>) {
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        (status, body.to_vec())
    }

    #[tokio::test]
    async fn client_endpoints_serve_meta_status_and_enforce_read_only() {
        let config = ClientConfig {
            socks5_listen: "127.0.0.1:1080".parse().unwrap(),
            http_listen: "127.0.0.1:8080".parse().unwrap(),
            server_addr: "10.0.0.2:12345".parse().unwrap(),
            server_name: "stunnel".into(),
            server_cert: PathBuf::from("/secret/cert.pem"),
            private_key: PathBuf::from("/secret/private_key.pem"),
            tunnel_type: TunnelType::S2nQuic,
            reverse_proxy: vec![ReverseProxyConfig {
                listen: "0.0.0.0:8081".parse().unwrap(),
                target: "127.0.0.1:3000".parse().unwrap(),
            }],
            tlstcp: TlsTcpConfig::default(),
            quic: QuicConfig {
                cc: CongestionControl::Bbr,
                loss_threshold: 20,
                fixed_bandwidth: 6_291_456,
            },
            otel: OtelConfig::for_service("stunnel-client"),
            admin: AdminConfig::default(),
            #[cfg(target_os = "macos")]
            macos_logging: Default::default(),
        };

        let quic = QuicConnectionTracker::new(QuicBackend::S2nQuic);
        quic.begin_attempt();
        quic.on_connected("42");
        let reverse = ClientReverseTracker::new(&config.reverse_proxy);
        reverse.set_bound(0, "0.0.0.0:8081".into());

        let app = router(AdminState::client(
            &config,
            crate::version("stunnel_client"),
            crate::build_info(),
            OtelMeta::disabled(&config.otel),
            quic,
            reverse,
        ));

        // GET /meta
        let (code, body) = send(&app, Method::GET, "/meta").await;
        assert_eq!(code, StatusCode::OK);
        let text = String::from_utf8(body).unwrap();
        assert!(!text.contains("/secret/"));
        let meta: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(meta["service"], "stunnel");
        assert_eq!(meta["role"], "client");
        assert_eq!(meta["config"]["tunnel_type"], "s2n-quic");
        assert_eq!(meta["config"]["quic"]["cc"], "bbr");
        assert_eq!(meta["otel"]["enabled"], false);
        assert_eq!(meta["otel"]["service_name"], "stunnel-client");

        // GET /status with query string
        let (code, body) = send(&app, Method::GET, "/status?x=1").await;
        assert_eq!(code, StatusCode::OK);
        let status: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(status["role"], "client");
        assert_eq!(status["quic_connection"]["state"], "connected");
        assert_eq!(status["quic_connection"]["connection_id"], "42");
        assert_eq!(status["reverse_proxy"]["supported"], true);
        assert_eq!(status["reverse_proxy"]["entries"][0]["state"], "bound");
        assert_eq!(
            status["reverse_proxy"]["entries"][0]["bound_addr"],
            "0.0.0.0:8081"
        );

        // HEAD /meta returns 200 and empty body
        let (code, body) = send(&app, Method::HEAD, "/meta").await;
        assert_eq!(code, StatusCode::OK);
        assert!(body.is_empty());

        // POST /meta is rejected with 405
        let (code, _) = send(&app, Method::POST, "/meta").await;
        assert_eq!(code, StatusCode::METHOD_NOT_ALLOWED);

        // Unknown route returns 404
        let (code, body) = send(&app, Method::GET, "/unknown").await;
        assert_eq!(code, StatusCode::NOT_FOUND);
        let err: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(err["error"], "not found");
    }

    #[tokio::test]
    async fn tlstcp_client_supports_reverse_proxy_and_omits_quic() {
        let config = ClientConfig {
            socks5_listen: "127.0.0.1:1080".parse().unwrap(),
            http_listen: "127.0.0.1:8080".parse().unwrap(),
            server_addr: "10.0.0.2:12345".parse().unwrap(),
            server_name: "stunnel".into(),
            server_cert: PathBuf::from("cert.pem"),
            private_key: PathBuf::from("key.pem"),
            tunnel_type: TunnelType::TlsTcp,
            reverse_proxy: vec![ReverseProxyConfig {
                listen: "0.0.0.0:8081".parse().unwrap(),
                target: "127.0.0.1:3000".parse().unwrap(),
            }],
            tlstcp: TlsTcpConfig {
                reverse_pool_size: 4,
            },
            quic: QuicConfig::default(),
            otel: OtelConfig::for_service("stunnel-client"),
            admin: AdminConfig::default(),
            #[cfg(target_os = "macos")]
            macos_logging: Default::default(),
        };

        let reverse = ClientReverseTracker::new(&config.reverse_proxy);
        let app = router(AdminState::client(
            &config,
            crate::version("stunnel_client"),
            crate::build_info(),
            OtelMeta::disabled(&config.otel),
            QuicConnectionTracker::disabled(),
            reverse,
        ));

        let (code, body) = send(&app, Method::GET, "/meta").await;
        assert_eq!(code, StatusCode::OK);
        let meta: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(meta["config"]["tunnel_type"], "tlstcp");
        assert_eq!(meta["config"]["tlstcp"]["reverse_pool_size"], 4);
        assert!(meta["config"]["quic"].is_null());

        let (code, body) = send(&app, Method::GET, "/status").await;
        assert_eq!(code, StatusCode::OK);
        let status: Value = serde_json::from_slice(&body).unwrap();
        assert!(status.get("quic_connection").is_none());
        assert_eq!(status["reverse_proxy"]["supported"], true);
        assert!(status["reverse_proxy"]["note"].is_null());
        assert_eq!(status["reverse_proxy"]["entries"][0]["state"], "pending");
    }

    #[tokio::test]
    async fn server_endpoints_describe_dual_listener_and_active_reverse_ports() {
        let config = ServerConfig {
            listen: "0.0.0.0:12345".parse().unwrap(),
            priv_key: PathBuf::from("/secret/server.key"),
            cert: PathBuf::from("/secret/server.crt"),
            quic: ServerQuicConfig {
                server_type: QuicBackend::Quinn,
                transport: QuicConfig {
                    cc: CongestionControl::Fixed,
                    loss_threshold: 15,
                    fixed_bandwidth: 10_000_000,
                },
            },
            otel: OtelConfig::for_service("stunnel-server"),
            admin: AdminConfig::default(),
        };

        let reverse = ServerReverseTracker::new();
        let _guard = reverse.register(
            "0.0.0.0:8081".into(),
            "0.0.0.0:8081".into(),
            "127.0.0.1:3000".into(),
        );

        let app = router(AdminState::server(
            &config,
            crate::version("stunnel_server"),
            crate::build_info(),
            OtelMeta::disabled(&config.otel),
            reverse,
        ));

        let (code, body) = send(&app, Method::GET, "/meta").await;
        assert_eq!(code, StatusCode::OK);
        let text = String::from_utf8(body).unwrap();
        assert!(!text.contains("/secret/"));
        let meta: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(meta["role"], "server");
        assert_eq!(meta["config"]["listen"], "0.0.0.0:12345");
        assert_eq!(meta["config"]["quic"]["server_type"], "quic");
        assert_eq!(meta["config"]["quic"]["cc"], "fixed");
        assert_eq!(meta["config"]["listeners"][0]["transport"], "tlstcp");
        assert_eq!(meta["config"]["listeners"][1]["transport"], "quic");
        assert!(
            meta["config"]["listen_note"]
                .as_str()
                .unwrap()
                .contains("simultaneously")
        );

        let (code, body) = send(&app, Method::GET, "/status").await;
        assert_eq!(code, StatusCode::OK);
        let status: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(status["role"], "server");
        assert!(status.get("quic_connection").is_none());
        assert_eq!(
            status["reverse_proxy"]["listeners"][0]["bound_addr"],
            "0.0.0.0:8081"
        );
        assert_eq!(
            status["reverse_proxy"]["listeners"][0]["target"],
            "127.0.0.1:3000"
        );
    }
}
