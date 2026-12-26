use anyhow::{Context, Result};
use serde::Deserialize;
use std::fs;
use std::path::Path;

#[derive(Debug, Deserialize, Clone)]
pub struct AuthConfig {
    pub method: Option<String>,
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

#[derive(Debug, Deserialize, Clone)]
pub struct ProxyConfig {
    pub name: String,
    #[serde(rename = "type", default = "default_proxy_type")]
    pub proxy_type: String,
    #[serde(rename = "localIP", default = "default_local_ip")]
    pub local_ip: String,
    #[serde(rename = "localPort")]
    pub local_port: u16,
    #[serde(rename = "remotePort")]
    pub remote_port: u16,
}

fn default_proxy_type() -> String {
    "tcp".to_string()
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

impl ServerConfig {
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        let content = fs::read_to_string(path.as_ref())
            .with_context(|| format!("failed to read server config: {}", path.as_ref().display()))?;
        let cfg: Self = toml::from_str(&content).context("failed to parse server TOML")?;
        Ok(cfg)
    }
}

impl ClientConfig {
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        let content = fs::read_to_string(path.as_ref())
            .with_context(|| format!("failed to read client config: {}", path.as_ref().display()))?;
        let cfg: Self = toml::from_str(&content).context("failed to parse client TOML")?;
        Ok(cfg)
    }
}
