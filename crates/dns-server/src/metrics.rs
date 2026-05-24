use crate::cache::DnsCache;
use anyhow::Result;
use http_body_util::Full;
use hyper::body::Bytes;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use prometheus::{
    Encoder, Histogram, HistogramOpts, IntCounter, IntGauge, Opts, Registry, TextEncoder,
};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;

#[derive(Clone)]
pub struct Metrics {
    registry: Registry,
    pub queries_total: IntCounter,
    pub queries_udp: IntCounter,
    pub queries_tcp: IntCounter,
    pub queries_doh: IntCounter,
    pub queries_doh_get: IntCounter,
    pub queries_doh_post: IntCounter,
    pub cache_hits: IntCounter,
    pub cache_misses: IntCounter,
    pub query_duration: Histogram,
    pub doh_query_duration: Histogram,
    pub upstream_queries: IntCounter,
    pub upstream_errors: IntCounter,
    pub cache_size: IntGauge,
}

impl Metrics {
    pub fn new() -> Self {
        let registry = Registry::new();

        let queries_total = IntCounter::with_opts(
            Opts::new("dns_queries_total", "Total number of DNS queries received")
        ).unwrap();
        registry.register(Box::new(queries_total.clone())).unwrap();

        let queries_udp = IntCounter::with_opts(
            Opts::new("dns_queries_udp_total", "Total number of UDP DNS queries received")
        ).unwrap();
        registry.register(Box::new(queries_udp.clone())).unwrap();

        let queries_tcp = IntCounter::with_opts(
            Opts::new("dns_queries_tcp_total", "Total number of TCP DNS queries received")
        ).unwrap();
        registry.register(Box::new(queries_tcp.clone())).unwrap();

        let queries_doh = IntCounter::with_opts(
            Opts::new("dns_queries_doh_total", "Total number of DoH DNS queries received")
        ).unwrap();
        registry.register(Box::new(queries_doh.clone())).unwrap();

        let queries_doh_get = IntCounter::with_opts(
            Opts::new("dns_queries_doh_get_total", "Total number of DoH GET queries received")
        ).unwrap();
        registry.register(Box::new(queries_doh_get.clone())).unwrap();

        let queries_doh_post = IntCounter::with_opts(
            Opts::new("dns_queries_doh_post_total", "Total number of DoH POST queries received")
        ).unwrap();
        registry.register(Box::new(queries_doh_post.clone())).unwrap();

        let cache_hits = IntCounter::with_opts(
            Opts::new("dns_cache_hits_total", "Total number of cache hits")
        ).unwrap();
        registry.register(Box::new(cache_hits.clone())).unwrap();

        let cache_misses = IntCounter::with_opts(
            Opts::new("dns_cache_misses_total", "Total number of cache misses")
        ).unwrap();
        registry.register(Box::new(cache_misses.clone())).unwrap();

        let query_duration = Histogram::with_opts(
            HistogramOpts::new(
                "dns_query_duration_seconds",
                "DNS query duration in seconds",
            )
            .buckets(vec![0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1.0, 5.0])
        ).unwrap();
        registry.register(Box::new(query_duration.clone())).unwrap();

        let doh_query_duration = Histogram::with_opts(
            HistogramOpts::new(
                "dns_doh_query_duration_seconds",
                "DoH DNS query duration in seconds",
            )
            .buckets(vec![0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1.0, 5.0])
        ).unwrap();
        registry.register(Box::new(doh_query_duration.clone())).unwrap();

        let upstream_queries = IntCounter::with_opts(
            Opts::new("dns_upstream_queries_total", "Total number of upstream DNS queries sent")
        ).unwrap();
        registry.register(Box::new(upstream_queries.clone())).unwrap();

        let upstream_errors = IntCounter::with_opts(
            Opts::new("dns_upstream_errors_total", "Total number of upstream DNS query errors")
        ).unwrap();
        registry.register(Box::new(upstream_errors.clone())).unwrap();

        let cache_size = IntGauge::with_opts(
            Opts::new("dns_cache_size", "Current number of entries in the cache")
        ).unwrap();
        registry.register(Box::new(cache_size.clone())).unwrap();

        Self {
            registry,
            queries_total,
            queries_udp,
            queries_tcp,
            queries_doh,
            queries_doh_get,
            queries_doh_post,
            cache_hits,
            cache_misses,
            query_duration,
            doh_query_duration,
            upstream_queries,
            upstream_errors,
            cache_size,
        }
    }

    pub fn observe_query_duration(&self, duration: Duration) {
        self.query_duration.observe(duration.as_secs_f64());
    }

    pub fn observe_doh_query_duration(&self, duration: Duration) {
        self.doh_query_duration.observe(duration.as_secs_f64());
    }

    pub fn cache_hit_rate(&self) -> f64 {
        let hits = self.cache_hits.get() as f64;
        let misses = self.cache_misses.get() as f64;
        let total = hits + misses;
        if total > 0.0 {
            hits / total
        } else {
            0.0
        }
    }

    pub fn gather(&self) -> String {
        let mut buffer = Vec::new();
        let encoder = TextEncoder::new();
        let metric_families = self.registry.gather();
        encoder.encode(&metric_families, &mut buffer).unwrap();
        String::from_utf8(buffer).unwrap_or_default()
    }
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

pub struct MetricsServer {
    addr: SocketAddr,
    metrics: Metrics,
    cache: Option<DnsCache>,
}

impl MetricsServer {
    pub fn new(addr: SocketAddr, metrics: Metrics) -> Self {
        Self {
            addr,
            metrics,
            cache: None,
        }
    }

    pub fn with_cache(mut self, cache: DnsCache) -> Self {
        self.cache = Some(cache);
        self
    }

    async fn update_cache_size(&self) {
        if let Some(cache) = &self.cache {
            let stats = cache.stats().await;
            self.metrics.cache_size.set(stats.size as i64);
        }
    }

    pub async fn run(self) -> Result<()> {
        let listener = TcpListener::bind(self.addr).await?;
        let metrics = Arc::new(self.metrics);
        let cache = self.cache.clone();

        loop {
            let (stream, _) = listener.accept().await?;
            let metrics = metrics.clone();
            let cache = cache.clone();

            tokio::spawn(async move {
                if let Some(cache) = &cache {
                    let stats = cache.stats().await;
                    metrics.cache_size.set(stats.size as i64);
                }

                let service = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let metrics = metrics.clone();
                    async move {
                        match (req.method(), req.uri().path()) {
                            (&hyper::Method::GET, "/metrics") => {
                                let response = Response::builder()
                                    .status(StatusCode::OK)
                                    .header("Content-Type", "text/plain; charset=utf-8")
                                    .body(Full::new(Bytes::from(metrics.gather())))
                                    .unwrap();
                                Ok::<_, hyper::Error>(response)
                            }
                            (&hyper::Method::GET, "/health") => {
                                let response = Response::builder()
                                    .status(StatusCode::OK)
                                    .header("Content-Type", "application/json")
                                    .body(Full::new(Bytes::from(r#"{"status":"ok"}"#)))
                                    .unwrap();
                                Ok::<_, hyper::Error>(response)
                            }
                            _ => {
                                let response = Response::builder()
                                    .status(StatusCode::NOT_FOUND)
                                    .body(Full::new(Bytes::from("Not Found")))
                                    .unwrap();
                                Ok::<_, hyper::Error>(response)
                            }
                        }
                    }
                });

                if let Err(e) = http1::Builder::new().serve_connection(stream, service).await {
                    eprintln!("Error serving metrics connection: {}", e);
                }
            });
        }
    }
}
