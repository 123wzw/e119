use dns_protocol::{DnsMessage, DnsQuestion};
use lru::LruCache;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;

#[derive(Debug, Clone)]
pub struct CacheEntry {
    pub message: DnsMessage,
    pub created_at: Instant,
    pub ttl: Duration,
}

impl CacheEntry {
    pub fn is_expired(&self) -> bool {
        self.created_at.elapsed() > self.ttl
    }

    pub fn remaining_ttl(&self) -> Duration {
        self.ttl.saturating_sub(self.created_at.elapsed())
    }
}

fn hash_question(question: &DnsQuestion) -> u64 {
    let mut hasher = DefaultHasher::new();
    question.name.to_string().hash(&mut hasher);
    (question.qtype as u16).hash(&mut hasher);
    (question.qclass as u16).hash(&mut hasher);
    hasher.finish()
}

#[derive(Clone)]
pub struct DnsCache {
    inner: Arc<RwLock<LruCache<u64, CacheEntry>>>,
}

impl DnsCache {
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: Arc::new(RwLock::new(LruCache::new(capacity.try_into().unwrap()))),
        }
    }

    pub async fn get(&self, question: &DnsQuestion) -> Option<CacheEntry> {
        let key = hash_question(question);
        let mut cache = self.inner.write().await;
        cache.get(&key).cloned().filter(|e| !e.is_expired())
    }

    pub async fn insert(&self, question: &DnsQuestion, message: &DnsMessage) {
        let ttl = message
            .answers
            .iter()
            .map(|r| r.ttl)
            .min()
            .unwrap_or(300);

        self.insert_with_ttl(question, message, ttl).await;
    }

    pub async fn insert_with_ttl(&self, question: &DnsQuestion, message: &DnsMessage, ttl: u32) {
        let key = hash_question(question);

        let entry = CacheEntry {
            message: message.clone(),
            created_at: Instant::now(),
            ttl: Duration::from_secs(ttl as u64),
        };

        let mut cache = self.inner.write().await;
        cache.put(key, entry);
    }

    pub async fn stats(&self) -> CacheStats {
        let cache = self.inner.read().await;
        CacheStats {
            size: cache.len(),
            capacity: cache.cap().into(),
        }
    }

    pub async fn clear(&self) {
        let mut cache = self.inner.write().await;
        cache.clear();
    }
}

#[derive(Debug, Clone)]
pub struct CacheStats {
    pub size: usize,
    pub capacity: usize,
}
