use crate::metrics::Metrics;
use crate::resolver::DnsResolver;
use anyhow::Result;
use base64::{engine::general_purpose, Engine as _};
use dns_protocol::DnsMessage;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode, Uri};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;
use tokio::net::TcpListener;
use tracing::{debug, error, info, warn};

const DOH_MIME_TYPE: &str = "application/dns-message";

pub struct DoHServer {
    addr: SocketAddr,
    resolver: DnsResolver,
    metrics: Metrics,
}

impl DoHServer {
    pub fn new(addr: SocketAddr, resolver: DnsResolver, metrics: Metrics) -> Self {
        Self {
            addr,
            resolver,
            metrics,
        }
    }

    pub async fn run(self) -> Result<()> {
        let listener = TcpListener::bind(self.addr).await?;
        info!("DoH server listening on http://{}", self.addr);

        let resolver = Arc::new(self.resolver);
        let metrics = Arc::new(self.metrics);

        loop {
            let (stream, _) = listener.accept().await?;
            let resolver = resolver.clone();
            let metrics = metrics.clone();

            tokio::spawn(async move {
                let service = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let resolver = resolver.clone();
                    let metrics = metrics.clone();
                    async move {
                        match handle_doh_request(req, resolver, metrics).await {
                            Ok(response) => Ok::<_, hyper::Error>(response),
                            Err(e) => {
                                error!("Error handling DoH request: {}", e);
                                let response = Response::builder()
                                    .status(StatusCode::INTERNAL_SERVER_ERROR)
                                    .body(Full::new(Bytes::from("Internal Server Error")))
                                    .unwrap();
                                Ok(response)
                            }
                        }
                    }
                });

                if let Err(e) = http1::Builder::new().serve_connection(stream, service).await {
                    warn!("DoH connection error: {}", e);
                }
            });
        }
    }
}

async fn handle_doh_request(
    req: Request<hyper::body::Incoming>,
    resolver: Arc<DnsResolver>,
    metrics: Arc<Metrics>,
) -> Result<Response<Full<Bytes>>> {
    let start = Instant::now();
    metrics.queries_doh.inc();
    metrics.queries_total.inc();

    let dns_query = match (req.method(), req.uri().path()) {
        (&hyper::Method::GET, "/dns-query") => {
            metrics.queries_doh_get.inc();
            parse_doh_get_request(req.uri())?
        }
        (&hyper::Method::POST, "/dns-query") => {
            metrics.queries_doh_post.inc();
            parse_doh_post_request(req).await?
        }
        (_, "/health") => {
            let response = Response::builder()
                .status(StatusCode::OK)
                .header("Content-Type", "application/json")
                .body(Full::new(Bytes::from(r#"{"status":"ok","service":"doh"}"#)))
                .unwrap();
            return Ok(response);
        }
        _ => {
            let response = Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Full::new(Bytes::from("Not Found")))
                .unwrap();
            return Ok(response);
        }
    };

    debug!("Received DoH DNS query, {} bytes", dns_query.len());

    let query = DnsMessage::parse(&dns_query)
        .map_err(|e| anyhow::anyhow!("Failed to parse DNS query: {}", e))?;

    let response = resolver
        .resolve(&query)
        .await
        .unwrap_or_else(|| DnsMessage::response_to(&query));

    let response_bytes = response
        .to_bytes()
        .map_err(|e| anyhow::anyhow!("Failed to serialize DNS response: {}", e))?;

    metrics.observe_doh_query_duration(start.elapsed());

    let response = Response::builder()
        .status(StatusCode::OK)
        .header("Content-Type", DOH_MIME_TYPE)
        .header("Content-Length", response_bytes.len())
        .body(Full::new(Bytes::from(response_bytes)))
        .unwrap();

    Ok(response)
}

fn parse_doh_get_request(uri: &Uri) -> Result<Vec<u8>> {
    let query = uri.query().unwrap_or("");
    let params: std::collections::HashMap<_, _> = url::form_urlencoded::parse(query.as_bytes()).collect();

    let dns_param = params
        .get("dns")
        .ok_or_else(|| anyhow::anyhow!("Missing 'dns' query parameter"))?;

    let dns_query = general_purpose::URL_SAFE_NO_PAD
        .decode(dns_param.as_bytes())
        .map_err(|e| anyhow::anyhow!("Invalid base64url encoding: {}", e))?;

    Ok(dns_query)
}

async fn parse_doh_post_request(mut req: Request<hyper::body::Incoming>) -> Result<Vec<u8>> {
    let content_type = req
        .headers()
        .get("Content-Type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    if content_type != DOH_MIME_TYPE {
        return Err(anyhow::anyhow!(
            "Invalid Content-Type, expected '{}'",
            DOH_MIME_TYPE
        ));
    }

    let body = req
        .body_mut()
        .collect()
        .await
        .map_err(|e| anyhow::anyhow!("Failed to read request body: {}", e))?;

    Ok(body.to_bytes().to_vec())
}
