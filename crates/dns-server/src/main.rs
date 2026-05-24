mod cache;
mod config;
mod doh;
mod metrics;
mod resolver;
mod server;

use anyhow::Result;
use clap::Parser;
use std::path::PathBuf;
use tracing::{info, Level};
use tracing_subscriber::FmtSubscriber;

#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    #[arg(short, long, default_value = "config.toml")]
    config: PathBuf,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();

    let subscriber = FmtSubscriber::builder()
        .with_max_level(Level::INFO)
        .finish();
    tracing::subscriber::set_global_default(subscriber)?;

    info!("Starting high-performance DNS server...");

    let config = config::Config::load(&args.config)?;
    info!("Loaded configuration from {:?}", args.config);

    let cache = cache::DnsCache::new(config.cache_size);
    let metrics = metrics::Metrics::new();

    let resolver = resolver::DnsResolver::new(
        config.upstream_dns.clone(),
        cache.clone(),
        metrics.clone(),
    );

    let dns_server = server::DnsServer::new(
        config.listen_addr,
        resolver.clone(),
        metrics.clone(),
    );

    let metrics_server = metrics::MetricsServer::new(
        config.metrics_addr,
        metrics.clone(),
    )
    .with_cache(cache.clone());

    let server_handle = tokio::spawn(async move {
        dns_server.run().await
    });

    let metrics_handle = tokio::spawn(async move {
        metrics_server.run().await
    });

    info!("DNS server listening on {}", config.listen_addr);
    info!("Metrics server listening on http://{}", config.metrics_addr);

    if config.doh_enabled {
        let doh_server = doh::DoHServer::new(
            config.doh_addr,
            resolver,
            metrics,
        );

        let doh_handle = tokio::spawn(async move {
            doh_server.run().await
        });

        info!("DoH server listening on http://{}/dns-query", config.doh_addr);

        tokio::try_join!(server_handle, metrics_handle, doh_handle)?;
    } else {
        tokio::try_join!(server_handle, metrics_handle)?;
    }

    Ok(())
}
