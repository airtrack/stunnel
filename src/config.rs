use std::{
    fs, io,
    net::SocketAddr,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Deserializer, Serialize, de::DeserializeOwned};

use crate::quic::{CongestionControl, QuicConfig};
use crate::telemetry::OtelConfig;
use crate::tlstcp::TlsTcpConfig;
use crate::tunnel::{MAX_REVERSE_POOL_SIZE, client::ReverseTunnel};

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
pub enum TunnelType {
    #[serde(rename = "tlstcp")]
    TlsTcp,
    #[serde(rename = "quic")]
    Quinn,
    #[serde(rename = "s2n-quic")]
    S2nQuic,
}

impl TunnelType {
    pub const fn quic_backend(self) -> Option<QuicBackend> {
        match self {
            Self::TlsTcp => None,
            Self::Quinn => Some(QuicBackend::Quinn),
            Self::S2nQuic => Some(QuicBackend::S2nQuic),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
pub enum QuicBackend {
    #[serde(rename = "quic")]
    Quinn,
    #[default]
    #[serde(rename = "s2n-quic")]
    S2nQuic,
}

impl QuicBackend {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Quinn => "quic",
            Self::S2nQuic => "s2n-quic",
        }
    }
}

#[derive(Debug, Default, Clone, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct AdminConfig {
    #[serde(default, deserialize_with = "parse_optional_socket_addr")]
    pub listen: Option<SocketAddr>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct ReverseProxyConfig {
    pub listen: SocketAddr,
    pub target: SocketAddr,
}

impl From<&ReverseProxyConfig> for ReverseTunnel {
    fn from(entry: &ReverseProxyConfig) -> Self {
        Self {
            listen: entry.listen,
            target: entry.target,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ClientConfig {
    pub socks5_listen: SocketAddr,
    pub http_listen: SocketAddr,
    pub server_addr: SocketAddr,
    pub server_name: String,
    pub server_cert: PathBuf,
    pub private_key: PathBuf,
    pub tunnel_type: TunnelType,

    #[serde(default)]
    pub reverse_proxy: Vec<ReverseProxyConfig>,

    #[serde(default)]
    pub tlstcp: TlsTcpConfig,

    #[serde(default)]
    pub quic: QuicConfig,

    #[serde(default = "client_otel")]
    pub otel: OtelConfig,

    #[serde(default)]
    pub admin: AdminConfig,

    #[cfg(target_os = "macos")]
    #[serde(default)]
    pub macos_logging: MacOsLogging,
}

impl ClientConfig {
    pub fn validate(&self) -> io::Result<()> {
        validate_non_empty(&self.server_name, "server_name")?;
        match self.tunnel_type {
            TunnelType::TlsTcp => validate_tlstcp(&self.tlstcp)?,
            TunnelType::Quinn | TunnelType::S2nQuic => validate_quic(&self.quic)?,
        }

        #[cfg(target_os = "macos")]
        if self.macos_logging.enable {
            validate_non_empty(&self.macos_logging.subsystem, "macos_logging.subsystem")?;
        }

        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct ServerQuicConfig {
    #[serde(default)]
    pub server_type: QuicBackend,
    #[serde(flatten)]
    pub transport: QuicConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    pub listen: SocketAddr,
    pub priv_key: PathBuf,
    pub cert: PathBuf,

    #[serde(default)]
    pub quic: ServerQuicConfig,

    #[serde(default = "server_otel")]
    pub otel: OtelConfig,

    #[serde(default)]
    pub admin: AdminConfig,
}

impl ServerConfig {
    pub fn validate(&self) -> io::Result<()> {
        validate_quic(&self.quic.transport)
    }
}

#[cfg(target_os = "macos")]
#[derive(Debug, Default, Clone, Deserialize)]
pub struct MacOsLogging {
    pub enable: bool,
    pub subsystem: String,
}

pub fn load_client(path: impl AsRef<Path>) -> io::Result<ClientConfig> {
    let path = path.as_ref();
    let config = read_toml::<ClientConfig>(path)?;
    config.validate()?;
    Ok(config)
}

pub fn load_server(path: impl AsRef<Path>) -> io::Result<ServerConfig> {
    let path = path.as_ref();
    let config = read_toml::<ServerConfig>(path)?;
    config.validate()?;
    Ok(config)
}

fn read_toml<T>(path: &Path) -> io::Result<T>
where
    T: DeserializeOwned,
{
    let content = fs::read_to_string(path).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("read config {}: {error}", path.display()),
        )
    })?;

    toml::from_str(&content).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("parse config {}: {error}", path.display()),
        )
    })
}

fn validate_tlstcp(config: &TlsTcpConfig) -> io::Result<()> {
    if config.reverse_pool_size > MAX_REVERSE_POOL_SIZE {
        return Err(invalid_config(format!(
            "tlstcp.reverse_pool_size must not exceed {MAX_REVERSE_POOL_SIZE}"
        )));
    }

    Ok(())
}

fn validate_quic(config: &QuicConfig) -> io::Result<()> {
    if config.loss_threshold == 0 {
        return Err(invalid_config("quic.loss_threshold must be greater than 0"));
    }

    if config.cc == CongestionControl::Fixed && config.fixed_bandwidth == 0 {
        return Err(invalid_config(
            "quic.fixed_bandwidth must be greater than 0 when cc is fixed",
        ));
    }

    Ok(())
}

fn validate_non_empty(value: &str, field: &str) -> io::Result<()> {
    if value.trim().is_empty() {
        Err(invalid_config(format!("{field} must not be empty")))
    } else {
        Ok(())
    }
}

fn invalid_config(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

fn parse_optional_socket_addr<'de, D>(deserializer: D) -> Result<Option<SocketAddr>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Option::<String>::deserialize(deserializer)?;
    let Some(addr) = raw.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    addr.parse::<SocketAddr>().map(Some).map_err(|error| {
        serde::de::Error::custom(format!("invalid admin.listen {addr:?}: {error}"))
    })
}

// The two binaries report under their own service name, so one dashboard can
// be read against either end without editing the config.
fn client_otel() -> OtelConfig {
    OtelConfig::for_service("stunnel-client")
}

fn server_otel() -> OtelConfig {
    OtelConfig::for_service("stunnel-server")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quic_defaults_are_applied() {
        let config: QuicConfig = toml::from_str("").unwrap();

        assert_eq!(config.cc, CongestionControl::Bbr);
        assert_eq!(config.loss_threshold, 20);
        assert_eq!(config.fixed_bandwidth, 6 * 1024 * 1024);
    }

    #[test]
    fn server_quic_config_keeps_legacy_flattened_fields() {
        let config: ServerQuicConfig = toml::from_str(
            r#"
                server_type = "quic"
                cc = "fixed"
                loss_threshold = 10
                fixed_bandwidth = 1024
            "#,
        )
        .unwrap();

        assert_eq!(config.server_type, QuicBackend::Quinn);
        assert_eq!(config.transport.cc, CongestionControl::Fixed);
        assert_eq!(config.transport.loss_threshold, 10);
        assert_eq!(config.transport.fixed_bandwidth, 1024);
    }

    #[test]
    fn tls_tcp_ignores_quic_config_and_allows_reverse_proxy() {
        let config = ClientConfig {
            socks5_listen: "127.0.0.1:1080".parse().unwrap(),
            http_listen: "127.0.0.1:8080".parse().unwrap(),
            server_addr: "127.0.0.1:12345".parse().unwrap(),
            server_name: "stunnel".to_string(),
            server_cert: PathBuf::new(),
            private_key: PathBuf::new(),
            tunnel_type: TunnelType::TlsTcp,
            reverse_proxy: vec![ReverseProxyConfig {
                listen: "127.0.0.1:8081".parse().unwrap(),
                target: "127.0.0.1:3000".parse().unwrap(),
            }],
            tlstcp: TlsTcpConfig {
                reverse_pool_size: 4,
            },
            quic: QuicConfig {
                cc: CongestionControl::Fixed,
                loss_threshold: 0,
                fixed_bandwidth: 0,
            },
            otel: client_otel(),
            admin: AdminConfig::default(),
            #[cfg(target_os = "macos")]
            macos_logging: MacOsLogging::default(),
        };

        assert!(config.validate().is_ok());
    }

    #[test]
    fn admin_config_is_optional_and_validates_socket_addr() {
        let client: ClientConfig = toml::from_str(
            r#"
                socks5_listen = "127.0.0.1:1080"
                http_listen = "127.0.0.1:8080"
                server_addr = "127.0.0.1:12345"
                server_name = "stunnel"
                server_cert = "cert.pem"
                private_key = "key.pem"
                tunnel_type = "tlstcp"
            "#,
        )
        .unwrap();
        assert_eq!(client.admin.listen, None);

        let server: ServerConfig = toml::from_str(
            r#"
                listen = "127.0.0.1:12345"
                priv_key = "key.pem"
                cert = "cert.pem"
                [admin]
                listen = " 127.0.0.1:9090 "
            "#,
        )
        .unwrap();
        assert_eq!(server.admin.listen, Some("127.0.0.1:9090".parse().unwrap()));

        let empty: ServerConfig = toml::from_str(
            r#"
                listen = "127.0.0.1:12345"
                priv_key = "key.pem"
                cert = "cert.pem"
                [admin]
                listen = "   "
            "#,
        )
        .unwrap();
        assert_eq!(empty.admin.listen, None);

        let error = toml::from_str::<ServerConfig>(
            r#"
                listen = "127.0.0.1:12345"
                priv_key = "key.pem"
                cert = "cert.pem"
                [admin]
                listen = "not-an-addr"
            "#,
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("admin.listen"), "{error}");
    }

    #[test]
    fn each_binary_defaults_to_its_own_service_name() {
        let client: ClientConfig = toml::from_str(
            r#"
                socks5_listen = "127.0.0.1:1080"
                http_listen = "127.0.0.1:8080"
                server_addr = "127.0.0.1:12345"
                server_name = "stunnel"
                server_cert = "cert.pem"
                private_key = "key.pem"
                tunnel_type = "tlstcp"
            "#,
        )
        .unwrap();
        assert_eq!(client.otel.service_name, "stunnel-client");

        let server: ServerConfig = toml::from_str(
            r#"
                listen = "127.0.0.1:12345"
                priv_key = "key.pem"
                cert = "cert.pem"
            "#,
        )
        .unwrap();
        assert_eq!(server.otel.service_name, "stunnel-server");

        // A config that names the service wins over the default.
        let client: ClientConfig = toml::from_str(
            r#"
                socks5_listen = "127.0.0.1:1080"
                http_listen = "127.0.0.1:8080"
                server_addr = "127.0.0.1:12345"
                server_name = "stunnel"
                server_cert = "cert.pem"
                private_key = "key.pem"
                tunnel_type = "tlstcp"
                otel = { endpoint = "http://127.0.0.1:4318", service_name = "stunnel-a" }
            "#,
        )
        .unwrap();
        assert_eq!(client.otel.service_name, "stunnel-a");
        assert_eq!(
            client.otel.resolved_endpoint().as_deref(),
            Some("http://127.0.0.1:4318")
        );
    }

    #[test]
    fn tlstcp_reverse_pool_size_defaults_to_zero_and_validates_limit() {
        let default_client: ClientConfig = toml::from_str(
            r#"
                socks5_listen = "127.0.0.1:1080"
                http_listen = "127.0.0.1:8080"
                server_addr = "127.0.0.1:12345"
                server_name = "stunnel"
                server_cert = "cert.pem"
                private_key = "key.pem"
                tunnel_type = "tlstcp"
            "#,
        )
        .unwrap();
        assert_eq!(default_client.tlstcp.reverse_pool_size, 0);
        assert!(default_client.validate().is_ok());

        let valid_pool: ClientConfig = toml::from_str(
            r#"
                socks5_listen = "127.0.0.1:1080"
                http_listen = "127.0.0.1:8080"
                server_addr = "127.0.0.1:12345"
                server_name = "stunnel"
                server_cert = "cert.pem"
                private_key = "key.pem"
                tunnel_type = "tlstcp"
                tlstcp = { reverse_pool_size = 4 }
            "#,
        )
        .unwrap();
        assert_eq!(valid_pool.tlstcp.reverse_pool_size, 4);
        assert!(valid_pool.validate().is_ok());

        let too_large: ClientConfig = toml::from_str(&format!(
            r#"
                socks5_listen = "127.0.0.1:1080"
                http_listen = "127.0.0.1:8080"
                server_addr = "127.0.0.1:12345"
                server_name = "stunnel"
                server_cert = "cert.pem"
                private_key = "key.pem"
                tunnel_type = "tlstcp"
                tlstcp = {{ reverse_pool_size = {} }}
            "#,
            MAX_REVERSE_POOL_SIZE + 1
        ))
        .unwrap();
        assert!(too_large.validate().is_err());

        // QUIC ignores tlstcp pool settings.
        let mut quic_client = too_large;
        quic_client.tunnel_type = TunnelType::S2nQuic;
        assert!(quic_client.validate().is_ok());
    }
}
