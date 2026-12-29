use anyhow::{Context, Result};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use std::fs;
use std::path::Path;

#[derive(Debug, Deserialize, Clone)]
pub struct AuthConfig {
    pub token: Option<String>,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct ServerTlsConfig {
    #[serde(default)]
    pub force: bool,
    #[serde(rename = "certFile")]
    pub cert_file: Option<String>,
    #[serde(rename = "keyFile")]
    pub key_file: Option<String>,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct ServerTransportConfig {
    #[serde(default)]
    pub ws: bool,
    pub tls: Option<ServerTlsConfig>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct ServerConfig {
    #[serde(rename = "bindAddr", default = "default_bind_addr")]
    pub bind_addr: String,
    #[serde(rename = "bindPort")]
    pub bind_port: u16,
    pub auth: Option<AuthConfig>,
    pub transport: Option<ServerTransportConfig>,
}

fn default_bind_addr() -> String {
    "0.0.0.0".to_string()
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct ClientTlsConfig {
    #[serde(default)]
    pub enable: bool,
    #[serde(rename = "trustedCaFile")]
    pub trusted_ca_file: Option<String>,
    #[serde(rename = "insecureSkipVerify", default)]
    pub insecure_skip_verify: bool,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct ClientTransportConfig {
    #[serde(rename = "proxyURL")]
    pub proxy_url: Option<String>,
    #[serde(rename = "wsPath", default = "default_ws_path")]
    pub ws_path: String,
    pub tls: Option<ClientTlsConfig>,
}

fn default_ws_path() -> String {
    "/".to_string()
}

#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum ProxyType {
    #[default]
    Tcp,
    #[serde(other)]
    Unsupported,
}

#[derive(Debug, Deserialize, Clone)]
pub struct ProxyConfig {
    pub name: String,
    #[serde(rename = "type", default)]
    pub proxy_type: ProxyType,
    #[serde(rename = "localIP", default = "default_local_ip")]
    pub local_ip: String,
    #[serde(rename = "localPort")]
    pub local_port: u16,
    #[serde(rename = "remotePort")]
    pub remote_port: u16,
}

fn default_local_ip() -> String {
    "127.0.0.1".to_string()
}

#[derive(Debug, Deserialize, Clone)]
pub struct ClientConfig {
    #[serde(rename = "serverAddr")]
    pub server_addr: String,
    #[serde(rename = "serverPort")]
    pub server_port: u16,
    pub auth: Option<AuthConfig>,
    pub transport: Option<ClientTransportConfig>,
    #[serde(default)]
    pub proxies: Vec<ProxyConfig>,
}

fn load_toml_config<T: DeserializeOwned>(path: impl AsRef<Path>, label: &str) -> Result<T> {
    let path = path.as_ref();
    let content = fs::read_to_string(path)
        .with_context(|| format!("failed to read {} config: {}", label, path.display()))?;
    toml::from_str(&content).with_context(|| format!("failed to parse {} TOML", label))
}

impl ServerConfig {
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        load_toml_config(path, "server")
    }

    pub fn tls_config(&self) -> Option<&ServerTlsConfig> {
        self.transport.as_ref().and_then(|t| t.tls.as_ref())
    }

    pub fn ws_enabled(&self) -> bool {
        self.transport.as_ref().map(|t| t.ws).unwrap_or(false)
    }

    pub fn auth_token(&self) -> String {
        self.auth
            .as_ref()
            .and_then(|a| a.token.clone())
            .unwrap_or_default()
    }
}

impl ClientConfig {
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        load_toml_config(path, "client")
    }

    pub fn tls_config(&self) -> Option<&ClientTlsConfig> {
        self.transport.as_ref().and_then(|t| t.tls.as_ref())
    }

    pub fn tls_enabled(&self) -> bool {
        self.tls_config().map(|t| t.enable).unwrap_or(false)
    }

    pub fn ws_path(&self) -> &str {
        self.transport
            .as_ref()
            .map(|t| t.ws_path.as_str())
            .unwrap_or("/")
    }

    pub fn proxy_url(&self) -> Option<&str> {
        self.transport
            .as_ref()
            .and_then(|t| t.proxy_url.as_deref())
            .filter(|s| !s.is_empty())
    }

    pub fn auth_token(&self) -> String {
        self.auth
            .as_ref()
            .and_then(|a| a.token.clone())
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_config_defaults_and_accessors() {
        let cfg: ServerConfig = toml::from_str(
            r#"
            bindPort = 7000
            [auth]
            method = "token"
            token = "secret"
            [transport]
            ws = true
            "#,
        )
        .unwrap();

        assert_eq!(cfg.bind_addr, "0.0.0.0");
        assert_eq!(cfg.bind_port, 7000);
        assert!(cfg.ws_enabled());
        assert_eq!(cfg.auth_token(), "secret");
        assert!(cfg.tls_config().is_none());
    }

    #[test]
    fn client_config_defaults_and_accessors() {
        let cfg: ClientConfig = toml::from_str(
            r#"
            serverAddr = "example.com"
            serverPort = 443
            [transport]
            proxyURL = ""
            [transport.tls]
            enable = true
            [[proxies]]
            name = "ssh"
            localPort = 22
            remotePort = 6000
            "#,
        )
        .unwrap();

        assert!(cfg.tls_enabled());
        assert_eq!(cfg.ws_path(), "/");
        assert_eq!(cfg.proxy_url(), None);
        assert_eq!(cfg.auth_token(), "");
        assert_eq!(cfg.proxies.len(), 1);
        assert_eq!(cfg.proxies[0].proxy_type, ProxyType::Tcp);
        assert_eq!(cfg.proxies[0].local_ip, "127.0.0.1");
    }

    #[test]
    fn proxy_type_parses_tcp_and_unknown() {
        let cfg: ClientConfig = toml::from_str(
            r#"
            serverAddr = "example.com"
            serverPort = 443
            [[proxies]]
            name = "tcp-ok"
            type = "tcp"
            localPort = 22
            remotePort = 6000
            [[proxies]]
            name = "udp-skip"
            type = "udp"
            localPort = 53
            remotePort = 6053
            "#,
        )
        .unwrap();

        assert_eq!(cfg.proxies[0].proxy_type, ProxyType::Tcp);
        assert_eq!(cfg.proxies[1].proxy_type, ProxyType::Unsupported);
    }
}
