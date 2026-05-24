use crate::metrics::Metrics;
use crate::resolver::DnsResolver;
use dns_protocol::{DnsMessage, ResponseCode};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;
use tokio::net::{TcpListener, UdpSocket};
use tracing::{debug, error, info, warn};

pub struct DnsServer {
    addr: SocketAddr,
    resolver: DnsResolver,
    metrics: Metrics,
}

impl DnsServer {
    pub fn new(addr: SocketAddr, resolver: DnsResolver, metrics: Metrics) -> Self {
        Self {
            addr,
            resolver,
            metrics,
        }
    }

    pub async fn run(self) -> anyhow::Result<()> {
        let udp_socket = UdpSocket::bind(self.addr).await?;
        let tcp_listener = TcpListener::bind(self.addr).await?;

        info!("DNS UDP server listening on {}", self.addr);
        info!("DNS TCP server listening on {}", self.addr);

        let udp_server = Self::run_udp(udp_socket, self.resolver.clone(), self.metrics.clone());
        let tcp_server = Self::run_tcp(tcp_listener, self.resolver.clone(), self.metrics.clone());

        tokio::try_join!(udp_server, tcp_server)?;

        Ok(())
    }

    async fn run_udp(
        socket: UdpSocket,
        resolver: DnsResolver,
        metrics: Metrics,
    ) -> anyhow::Result<()> {
        let socket = Arc::new(socket);
        let mut buf = vec![0u8; 512];

        loop {
            let (len, src) = socket.recv_from(&mut buf).await?;
            let data = buf[..len].to_vec();
            let socket = socket.clone();
            let resolver = resolver.clone();
            let metrics = metrics.clone();

            tokio::spawn(async move {
                metrics.queries_total.inc();
                metrics.queries_udp.inc();
                let start = Instant::now();

                match Self::handle_udp_query(&data, resolver).await {
                    Ok(response) => {
                        if let Err(e) = socket.send_to(&response, src).await {
                            error!("Failed to send UDP response: {}", e);
                        }
                    }
                    Err(e) => {
                        warn!("Error handling UDP query: {}", e);
                    }
                }

                metrics.observe_query_duration(start.elapsed());
            });
        }
    }

    async fn handle_udp_query(data: &[u8], resolver: DnsResolver) -> anyhow::Result<Vec<u8>> {
        let query = DnsMessage::parse(data)?;
        debug!("Received UDP query: {:?}", query.header);

        let response = if let Some(resp) = resolver.resolve(&query).await {
            resp
        } else {
            let mut resp = DnsMessage::response_to(&query);
            resp.set_rcode(ResponseCode::ServerFailure);
            resp
        };

        Ok(response.to_bytes()?)
    }

    async fn run_tcp(
        listener: TcpListener,
        resolver: DnsResolver,
        metrics: Metrics,
    ) -> anyhow::Result<()> {
        loop {
            let (stream, src) = listener.accept().await?;
            let resolver = resolver.clone();
            let metrics = metrics.clone();

            tokio::spawn(async move {
                debug!("New TCP connection from {}", src);
                metrics.queries_total.inc();
                metrics.queries_tcp.inc();

                if let Err(e) = Self::handle_tcp_connection(stream, resolver, metrics).await {
                    warn!("Error handling TCP connection: {}", e);
                }
            });
        }
    }

    async fn handle_tcp_connection(
        mut stream: tokio::net::TcpStream,
        resolver: DnsResolver,
        metrics: Metrics,
    ) -> anyhow::Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let start = Instant::now();

        let mut len_buf = [0u8; 2];
        stream.read_exact(&mut len_buf).await?;
        let msg_len = u16::from_be_bytes(len_buf) as usize;

        let mut buf = vec![0u8; msg_len];
        stream.read_exact(&mut buf).await?;

        let query = DnsMessage::parse(&buf)?;
        debug!("Received TCP query: {:?}", query.header);

        let response = if let Some(resp) = resolver.resolve(&query).await {
            resp
        } else {
            let mut resp = DnsMessage::response_to(&query);
            resp.set_rcode(ResponseCode::ServerFailure);
            resp
        };

        let response_bytes = response.to_bytes()?;
        let response_len = (response_bytes.len() as u16).to_be_bytes();

        stream.write_all(&response_len).await?;
        stream.write_all(&response_bytes).await?;
        stream.flush().await?;

        metrics.observe_query_duration(start.elapsed());

        Ok(())
    }
}
