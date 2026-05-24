use crate::cache::{CacheEntry, DnsCache};
use crate::metrics::Metrics;
use dns_protocol::{DnsMessage, DnsQuestion, ResponseCode};
use std::time::Duration;
use tokio::net::UdpSocket;
use tracing::{debug, error, warn};

const NEGATIVE_CACHE_TTL: u32 = 5;
const MAX_CNAME_CHASE_DEPTH: usize = 10;

#[derive(Debug, thiserror::Error)]
pub enum ResolverError {
    #[error("Response ID mismatch")]
    IdMismatch,
    #[error("Not a response message")]
    NotAResponse,
    #[error("Question section mismatch")]
    QuestionMismatch,
    #[error("Invalid response code: {0}")]
    InvalidResponseCode(ResponseCode),
    #[error("Upstream query failed: {0}")]
    UpstreamError(String),
}

#[derive(Clone)]
pub struct DnsResolver {
    upstream_dns: Vec<String>,
    cache: DnsCache,
    metrics: Metrics,
}

impl DnsResolver {
    pub fn new(upstream_dns: Vec<String>, cache: DnsCache, metrics: Metrics) -> Self {
        Self {
            upstream_dns,
            cache,
            metrics,
        }
    }

    fn get_upstream(&self) -> &str {
        &self.upstream_dns[0]
    }

    pub async fn resolve(&self, query: &DnsMessage) -> Option<DnsMessage> {
        if query.questions.is_empty() {
            return None;
        }

        let question = &query.questions[0];

        if let Some(cached) = self.cache.get(question).await {
            self.metrics.cache_hits.inc();
            debug!("Cache hit for {}", question.name);
            return Some(self.build_response(query, cached));
        }

        self.metrics.cache_misses.inc();
        debug!("Cache miss for {}", question.name);

        match self.resolve_with_validation(query).await {
            Ok(response) => {
                if self.should_cache(&response) {
                    self.cache_response(question, &response).await;
                }
                Some(response)
            }
            Err(e) => {
                self.metrics.upstream_errors.inc();
                warn!("DNS resolution failed: {}", e);
                None
            }
        }
    }

    async fn cache_response(&self, question: &DnsQuestion, response: &DnsMessage) {
        match response.header.flags.rcode {
            ResponseCode::NameError => {
                self.cache
                    .insert_with_ttl(question, response, NEGATIVE_CACHE_TTL)
                    .await;
                debug!(
                    "Cached NXDOMAIN response for {} with TTL {}s",
                    question.name, NEGATIVE_CACHE_TTL
                );
            }
            ResponseCode::NoError => {
                self.cache.insert(question, response).await;
                debug!("Cached response for {}", question.name);
            }
            _ => {}
        }
    }

    async fn resolve_with_validation(&self, query: &DnsMessage) -> Result<DnsMessage, ResolverError> {
        let response = self.query_upstream(query).await?;
        self.validate_response(query, &response)?;
        Ok(response)
    }

    fn validate_response(&self, query: &DnsMessage, response: &DnsMessage) -> Result<(), ResolverError> {
        if response.header.id != query.header.id {
            return Err(ResolverError::IdMismatch);
        }

        if !response.header.flags.qr {
            return Err(ResolverError::NotAResponse);
        }

        if response.questions.len() != query.questions.len() {
            return Err(ResolverError::QuestionMismatch);
        }

        for (q1, q2) in query.questions.iter().zip(response.questions.iter()) {
            if !Self::questions_match(q1, q2) {
                return Err(ResolverError::QuestionMismatch);
            }
        }

        match response.header.flags.rcode {
            ResponseCode::NoError => Ok(()),
            ResponseCode::NameError => Ok(()),
            rcode => Err(ResolverError::InvalidResponseCode(rcode)),
        }
    }

    fn questions_match(q1: &DnsQuestion, q2: &DnsQuestion) -> bool {
        q1.name.to_string().to_lowercase() == q2.name.to_string().to_lowercase()
            && q1.qtype == q2.qtype
            && q1.qclass == q2.qclass
    }

    fn should_cache(&self, response: &DnsMessage) -> bool {
        match response.header.flags.rcode {
            ResponseCode::NoError => {
                !response.answers.is_empty()
                    || !response.authorities.is_empty()
                    || !response.additionals.is_empty()
            }
            ResponseCode::NameError => true,
            _ => false,
        }
    }

    fn build_response(&self, query: &DnsMessage, cached: CacheEntry) -> DnsMessage {
        let mut response = DnsMessage::response_to(query);
        response.header.flags.rcode = cached.message.header.flags.rcode;

        let remaining_ttl = cached.remaining_ttl().as_secs() as u32;

        for answer in &cached.message.answers {
            let mut answer = answer.clone();
            answer.ttl = remaining_ttl;
            response.add_answer(answer);
        }

        for authority in &cached.message.authorities {
            let mut authority = authority.clone();
            authority.ttl = remaining_ttl;
            response.add_authority(authority);
        }

        for additional in &cached.message.additionals {
            let mut additional = additional.clone();
            additional.ttl = remaining_ttl;
            response.add_additional(additional);
        }

        response
    }

    async fn query_upstream(&self, query: &DnsMessage) -> Result<DnsMessage, ResolverError> {
        self.metrics.upstream_queries.inc();

        let upstream = self.get_upstream();
        debug!("Querying upstream DNS: {}", upstream);

        let socket = UdpSocket::bind("0.0.0.0:0")
            .await
            .map_err(|e| ResolverError::UpstreamError(format!("Failed to bind UDP socket: {}", e)))?;

        socket
            .connect(upstream)
            .await
            .map_err(|e| ResolverError::UpstreamError(format!("Failed to connect to upstream: {}", e)))?;

        let query_bytes = query
            .to_bytes()
            .map_err(|e| ResolverError::UpstreamError(format!("Failed to serialize query: {}", e)))?;

        socket
            .send(&query_bytes)
            .await
            .map_err(|e| ResolverError::UpstreamError(format!("Failed to send query: {}", e)))?;

        let mut buf = vec![0u8; 512];
        let len = tokio::time::timeout(Duration::from_secs(5), socket.recv(&mut buf))
            .await
            .map_err(|_| ResolverError::UpstreamError("Upstream query timed out".to_string()))?
            .map_err(|e| ResolverError::UpstreamError(format!("Failed to receive response: {}", e)))?;

        buf.truncate(len);

        let response = DnsMessage::parse(&buf)
            .map_err(|e| ResolverError::UpstreamError(format!("Failed to parse response: {}", e)))?;

        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dns_protocol::{DnsFlags, DnsHeader, DnsQuestion, DomainName, RecordClass, RecordType};

    fn create_test_query() -> DnsMessage {
        let name = DomainName::from_str("example.com").unwrap();
        let question = DnsQuestion::new(name, RecordType::A, RecordClass::IN);
        DnsMessage::query(0x1234, question)
    }

    fn create_test_response(query: &DnsMessage, rcode: ResponseCode) -> DnsMessage {
        let mut response = DnsMessage::response_to(query);
        response.header.flags.rcode = rcode;
        response
    }

    #[test]
    fn test_validate_response_id_mismatch() {
        let query = create_test_query();
        let mut response = create_test_response(&query, ResponseCode::NoError);
        response.header.id = 0x5678;

        let resolver = DnsResolver {
            upstream_dns: vec![],
            cache: DnsCache::new(100),
            metrics: Metrics::new(),
        };

        assert!(matches!(
            resolver.validate_response(&query, &response),
            Err(ResolverError::IdMismatch)
        ));
    }

    #[test]
    fn test_validate_response_not_a_response() {
        let query = create_test_query();
        let mut response = create_test_response(&query, ResponseCode::NoError);
        response.header.flags.qr = false;

        let resolver = DnsResolver {
            upstream_dns: vec![],
            cache: DnsCache::new(100),
            metrics: Metrics::new(),
        };

        assert!(matches!(
            resolver.validate_response(&query, &response),
            Err(ResolverError::NotAResponse)
        ));
    }

    #[test]
    fn test_validate_response_question_mismatch() {
        let query = create_test_query();
        let mut response = create_test_response(&query, ResponseCode::NoError);
        response.questions.clear();

        let resolver = DnsResolver {
            upstream_dns: vec![],
            cache: DnsCache::new(100),
            metrics: Metrics::new(),
        };

        assert!(matches!(
            resolver.validate_response(&query, &response),
            Err(ResolverError::QuestionMismatch)
        ));
    }

    #[test]
    fn test_validate_response_valid() {
        let query = create_test_query();
        let response = create_test_response(&query, ResponseCode::NoError);

        let resolver = DnsResolver {
            upstream_dns: vec![],
            cache: DnsCache::new(100),
            metrics: Metrics::new(),
        };

        assert!(resolver.validate_response(&query, &response).is_ok());
    }

    #[test]
    fn test_validate_response_nxdomain() {
        let query = create_test_query();
        let response = create_test_response(&query, ResponseCode::NameError);

        let resolver = DnsResolver {
            upstream_dns: vec![],
            cache: DnsCache::new(100),
            metrics: Metrics::new(),
        };

        assert!(resolver.validate_response(&query, &response).is_ok());
    }

    #[test]
    fn test_validate_response_invalid_rcode() {
        let query = create_test_query();
        let response = create_test_response(&query, ResponseCode::ServerFailure);

        let resolver = DnsResolver {
            upstream_dns: vec![],
            cache: DnsCache::new(100),
            metrics: Metrics::new(),
        };

        assert!(matches!(
            resolver.validate_response(&query, &response),
            Err(ResolverError::InvalidResponseCode(ResponseCode::ServerFailure))
        ));
    }

    #[test]
    fn test_should_cache_noerror_with_answers() {
        let query = create_test_query();
        let mut response = create_test_response(&query, ResponseCode::NoError);
        response.answers.push(dns_protocol::DnsRecord {
            name: DomainName::from_str("example.com").unwrap(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: dns_protocol::RData::A(std::net::Ipv4Addr::new(93, 184, 216, 34)),
        });

        let resolver = DnsResolver {
            upstream_dns: vec![],
            cache: DnsCache::new(100),
            metrics: Metrics::new(),
        };

        assert!(resolver.should_cache(&response));
    }

    #[test]
    fn test_should_cache_nxdomain() {
        let query = create_test_query();
        let response = create_test_response(&query, ResponseCode::NameError);

        let resolver = DnsResolver {
            upstream_dns: vec![],
            cache: DnsCache::new(100),
            metrics: Metrics::new(),
        };

        assert!(resolver.should_cache(&response));
    }

    #[test]
    fn test_should_not_cache_server_failure() {
        let query = create_test_query();
        let response = create_test_response(&query, ResponseCode::ServerFailure);

        let resolver = DnsResolver {
            upstream_dns: vec![],
            cache: DnsCache::new(100),
            metrics: Metrics::new(),
        };

        assert!(!resolver.should_cache(&response));
    }

    #[test]
    fn test_questions_match_case_insensitive() {
        let q1 = DnsQuestion::new(
            DomainName::from_str("EXAMPLE.COM").unwrap(),
            RecordType::A,
            RecordClass::IN,
        );
        let q2 = DnsQuestion::new(
            DomainName::from_str("example.com").unwrap(),
            RecordType::A,
            RecordClass::IN,
        );

        assert!(DnsResolver::questions_match(&q1, &q2));
    }
}
