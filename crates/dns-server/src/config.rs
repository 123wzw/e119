use anyhow::{Context, Result};
use serde::Deserialize;
use std::net::SocketAddr;
use std::path::Path;
use tracing::info;

#[derive(Debug, Deserialize, Clone)]
pub struct Config {
    #[serde(default = "default_listen_addr")]
    pub listen_addr: SocketAddr,

    #[serde(default = "default_metrics_addr")]
    pub metrics_addr: SocketAddr,

    #[serde(default = "default_doh_addr")]
    pub doh_addr: SocketAddr,

    #[serde(default = "default_doh_enabled")]
    pub doh_enabled: bool,

    #[serde(default = "default_upstream_dns")]
    pub upstream_dns: Vec<String>,

    #[serde(default = "default_cache_size")]
    pub cache_size: usize,
}

fn default_listen_addr() -> SocketAddr {
    "0.0.0.0:53".parse().unwrap()
}

fn default_metrics_addr() -> SocketAddr {
    "127.0.0.1:9153".parse().unwrap()
}

fn default_doh_addr() -> SocketAddr {
    "127.0.0.1:3000".parse().unwrap()
}

fn default_doh_enabled() -> bool {
    true
}

fn default_upstream_dns() -> Vec<String> {
    vec![
        "8.8.8.8:53".to_string(),
        "8.8.4.4:53".to_string(),
        "1.1.1.1:53".to_string(),
    ]
}

fn default_cache_size() -> usize {
    10000
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        if path.exists() {
            let content = std::fs::read_to_string(path)
                .with_context(|| format!("Failed to read config file: {:?}", path))?;
            let config: Config = toml::from_str(&content)
                .with_context(|| format!("Failed to parse config file: {:?}", path))?;
            Ok(config)
        } else {
            info!("Config file not found, using defaults");
            Ok(Self::default())
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen_addr: default_listen_addr(),
            metrics_addr: default_metrics_addr(),
            doh_addr: default_doh_addr(),
            doh_enabled: default_doh_enabled(),
            upstream_dns: default_upstream_dns(),
            cache_size: default_cache_size(),
        }
    }
}
