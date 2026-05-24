use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use reqwest::Client;
use serde::Deserialize;
use std::net::UdpSocket;
use std::time::Duration;
use tracing::{info, Level};
use tracing_subscriber::FmtSubscriber;

#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Cli {
    #[arg(long, default_value = "http://127.0.0.1:9153")]
    admin_url: String,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    Start {
        #[arg(short, long, default_value = "config.toml")]
        config: String,
    },
    Stop,
    Reload,
    Status,
    CacheStats,
    CacheClear,
    Query {
        domain: String,
        #[arg(short, long, default_value = "A")]
        record_type: String,
        #[arg(short, long, default_value = "127.0.0.1:53")]
        server: String,
    },
    Metrics,
}

#[derive(Debug, Deserialize)]
struct HealthResponse {
    status: String,
}

#[derive(Debug, Deserialize)]
struct CacheStatsResponse {
    size: usize,
    capacity: usize,
    hit_rate: f64,
}

async fn get_metrics(admin_url: &str) -> Result<String> {
    let client = Client::new();
    let response = client
        .get(format!("{}/metrics", admin_url))
        .send()
        .await
        .context("Failed to fetch metrics")?;
    Ok(response.text().await?)
}

async fn get_health(admin_url: &str) -> Result<HealthResponse> {
    let client = Client::new();
    let response = client
        .get(format!("{}/health", admin_url))
        .send()
        .await
        .context("Failed to fetch health status")?;
    Ok(response.json().await?)
}

fn dns_query(domain: &str, record_type: &str, server: &str) -> Result<()> {
    use dns_protocol::{DnsMessage, DnsQuestion, DomainName, RecordClass, RecordType};

    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.set_read_timeout(Some(Duration::from_secs(5)))?;
    socket.connect(server)?;

    let name = DomainName::from_str(domain)?;
    let qtype = match record_type.to_uppercase().as_str() {
        "A" => RecordType::A,
        "AAAA" => RecordType::AAAA,
        "CNAME" => RecordType::CNAME,
        "MX" => RecordType::MX,
        "NS" => RecordType::NS,
        "TXT" => RecordType::TXT,
        "PTR" => RecordType::PTR,
        "SOA" => RecordType::SOA,
        _ => {
            eprintln!("Unsupported record type: {}", record_type);
            return Ok(());
        }
    };

    let question = DnsQuestion::new(name, qtype, RecordClass::IN);
    let query = DnsMessage::query(rand::random(), question);

    let query_bytes = query.to_bytes()?;
    socket.send(&query_bytes)?;

    let mut buf = vec![0u8; 512];
    let len = socket.recv(&mut buf)?;
    buf.truncate(len);

    let response = DnsMessage::parse(&buf)?;

    println!(";; Query: {} {}", record_type, domain);
    println!(";; Response code: {:?}", response.header.flags.rcode);
    println!(";; Answers: {}", response.header.ancount);
    println!();

    for answer in &response.answers {
        println!(
            "{}\t{}\t{:?}\t{:?}\t{}",
            answer.name,
            answer.ttl,
            answer.rclass,
            answer.rtype,
            format_rdata(&answer.rdata)
        );
    }

    Ok(())
}

fn format_rdata(rdata: &dns_protocol::RData) -> String {
    match rdata {
        dns_protocol::RData::A(ip) => ip.to_string(),
        dns_protocol::RData::AAAA(ip) => ip.to_string(),
        dns_protocol::RData::CNAME(name) => name.to_string(),
        dns_protocol::RData::NS(name) => name.to_string(),
        dns_protocol::RData::PTR(name) => name.to_string(),
        dns_protocol::RData::MX { preference, exchange } => {
            format!("{} {}", preference, exchange)
        }
        dns_protocol::RData::TXT(parts) => parts.join(" "),
        dns_protocol::RData::SOA {
            mname,
            rname,
            serial,
            refresh,
            retry,
            expire,
            minimum,
        } => format!(
            "{} {} {} {} {} {} {}",
            mname, rname, serial, refresh, retry, expire, minimum
        ),
        dns_protocol::RData::SRV {
            priority,
            weight,
            port,
            target,
        } => format!("{} {} {} {}", priority, weight, port, target),
        dns_protocol::RData::Unknown(data) => format!("{:?}", data),
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let subscriber = FmtSubscriber::builder()
        .with_max_level(Level::INFO)
        .finish();
    tracing::subscriber::set_global_default(subscriber)?;

    let cli = Cli::parse();

    match cli.command {
        Commands::Start { config } => {
            info!("Starting DNS server with config: {}", config);
            let status = std::process::Command::new("dns-server")
                .arg("--config")
                .arg(&config)
                .spawn();
            
            match status {
                Ok(_) => info!("DNS server started"),
                Err(e) => eprintln!("Failed to start server: {}", e),
            }
        }
        Commands::Stop => {
            info!("Stopping DNS server...");
            eprintln!("Stop command requires PID tracking. Use Ctrl+C or system service management.");
        }
        Commands::Reload => {
            info!("Reloading configuration...");
            eprintln!("Configuration reload not yet implemented.");
        }
        Commands::Status => {
            match get_health(&cli.admin_url).await {
                Ok(health) => {
                    println!("Server status: {}", health.status);
                }
                Err(e) => {
                    eprintln!("Server is not running: {}", e);
                }
            }
        }
        Commands::CacheStats => {
            match get_metrics(&cli.admin_url).await {
                Ok(metrics) => {
                    let hits = metrics
                        .lines()
                        .find(|l| l.starts_with("dns_cache_hits_total"))
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("0");
                    let misses = metrics
                        .lines()
                        .find(|l| l.starts_with("dns_cache_misses_total"))
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("0");
                    let size = metrics
                        .lines()
                        .find(|l| l.starts_with("dns_cache_size"))
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("0");

                    let hits: f64 = hits.parse().unwrap_or(0.0);
                    let misses: f64 = misses.parse().unwrap_or(0.0);
                    let hit_rate = if hits + misses > 0.0 {
                        hits / (hits + misses) * 100.0
                    } else {
                        0.0
                    };

                    println!("Cache Statistics:");
                    println!("  Current entries: {}", size);
                    println!("  Total hits: {}", hits);
                    println!("  Total misses: {}", misses);
                    println!("  Hit rate: {:.2}%", hit_rate);
                }
                Err(e) => {
                    eprintln!("Failed to get cache stats: {}", e);
                }
            }
        }
        Commands::CacheClear => {
            info!("Clearing cache...");
            eprintln!("Cache clear not implemented via API yet.");
        }
        Commands::Query {
            domain,
            record_type,
            server,
        } => {
            if let Err(e) = dns_query(&domain, &record_type, &server) {
                eprintln!("Query failed: {}", e);
            }
        }
        Commands::Metrics => match get_metrics(&cli.admin_url).await {
            Ok(metrics) => {
                println!("{}", metrics);
            }
            Err(e) => {
                eprintln!("Failed to get metrics: {}", e);
            }
        },
    }

    Ok(())
}
