use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use diting_upstream_core::framing::{dot_response_length, encode_length_prefixed, DotLength};
use diting_upstream_core::pool::{Acquired, DotPool};
use diting_upstream_core::tuning::TUNING;
use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use crate::resolver::dial::Dialer;

const DOT_RETRY_LIMIT: u32 = 1;

#[derive(Default)]
struct Pooled {
    streams: HashMap<u64, TlsStream<TcpStream>>,
    next_id: u64,
}

struct Shared {
    pool: DotPool,
    pooled: Mutex<Pooled>,
}

impl Shared {
    fn purge_expired(&self, now_ms: i64) {
        let ids = self.pool.purge_expired(now_ms);
        if ids.is_empty() {
            return;
        }
        let mut pooled = self
            .pooled
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        for id in ids {
            pooled.streams.remove(&id);
        }
    }

    fn lock(&self) -> MutexGuard<'_, Pooled> {
        self.pooled
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }
}

pub struct DotClient {
    config: Arc<ClientConfig>,
    shared: Arc<Shared>,
    cleanup: Mutex<Option<JoinHandle<()>>>,
}

impl DotClient {
    pub fn new(trust: &crate::resolver::trust::UpstreamTrust) -> Self {
        Self {
            config: trust.client_config(&crate::resolver::trust::DOT_ALPN),
            shared: Arc::new(Shared {
                pool: DotPool::new(),
                pooled: Mutex::new(Pooled::default()),
            }),
            cleanup: Mutex::new(None),
        }
    }

    pub async fn query(
        &self,
        dialer: &Dialer,
        host: &str,
        port: &str,
        query: &[u8],
    ) -> Result<Vec<u8>, String> {
        self.ensure_cleanup();
        let key = pool_key(host, port);

        if let Some((id, mut stream)) = self.take(&key) {
            let probe = Duration::from_nanos(TUNING.dot_probe_timeout_ns.max(1) as u64);
            match timeout(probe, exchange(&mut stream, query)).await {
                Ok(Ok(response)) => {
                    self.put(&key, id, stream);
                    return Ok(response);
                }
                _ => drop(stream),
            }
        }

        let mut last_error = String::new();
        for attempt in 0..=DOT_RETRY_LIMIT {
            let outcome = match self.dial(dialer, host, port).await {
                Ok(stream) => self.exchange_within(&key, stream, query).await,
                Err(error) => Err(error),
            };
            match outcome {
                Ok(response) => return Ok(response),
                Err(error) => {
                    let retry = attempt < DOT_RETRY_LIMIT && retryable_transport(&error);
                    last_error = error;
                    if !retry {
                        break;
                    }
                }
            }
        }
        Err(last_error)
    }

    async fn dial(
        &self,
        dialer: &Dialer,
        host: &str,
        port: &str,
    ) -> Result<TlsStream<TcpStream>, String> {
        let tcp = dialer
            .connect_tcp(host, port)
            .await
            .map_err(|error| format!("DoT dial: {error}"))?;
        let name = ServerName::try_from(host.to_string())
            .map_err(|error| format!("DoT TLS handshake: {error}"))?;
        let budget = Duration::from_nanos(TUNING.query_timeout_dot_ns.max(1) as u64);
        match timeout(
            budget,
            TlsConnector::from(self.config.clone()).connect(name, tcp),
        )
        .await
        {
            Ok(Ok(stream)) => Ok(stream),
            Ok(Err(error)) => Err(format!("DoT TLS handshake: {error}")),
            Err(_) => Err("DoT TLS handshake: timed out".to_string()),
        }
    }

    async fn exchange_within(
        &self,
        key: &str,
        mut stream: TlsStream<TcpStream>,
        query: &[u8],
    ) -> Result<Vec<u8>, String> {
        let budget = Duration::from_nanos(TUNING.query_timeout_dot_ns.max(1) as u64);
        let outcome = timeout(budget, exchange(&mut stream, query)).await;
        match outcome {
            Ok(Ok(response)) => {
                let id = self.register();
                self.put(key, id, stream);
                Ok(response)
            }
            Ok(Err(error)) => Err(error),
            Err(_) => Err("DoT read response: timed out".to_string()),
        }
    }

    fn take(&self, key: &str) -> Option<(u64, TlsStream<TcpStream>)> {
        let mut pooled = self.lock();
        loop {
            match self.shared.pool.acquire(key, crate::resolver::now_ms())? {
                Acquired::Idle(id) => {
                    if let Some(stream) = pooled.streams.remove(&id) {
                        return Some((id, stream));
                    }
                }
                Acquired::Expired(id) => {
                    pooled.streams.remove(&id);
                }
            }
        }
    }

    fn put(&self, key: &str, id: u64, stream: TlsStream<TcpStream>) {
        let mut pooled = self.lock();
        if self.shared.pool.release(key, id, crate::resolver::now_ms()) {
            pooled.streams.insert(id, stream);
        }
    }

    fn register(&self) -> u64 {
        let mut pooled = self.lock();
        pooled.next_id += 1;
        pooled.next_id
    }

    pub fn close_all(&self) {
        self.stop_cleanup();
        {
            let mut pooled = self.lock();
            pooled.streams.clear();
        }
        self.shared.pool.close_all();
    }

    pub fn idle(&self, key: &str) -> u32 {
        self.shared.pool.len(key)
    }

    fn ensure_cleanup(&self) {
        let mut cleanup = self
            .cleanup
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if cleanup.is_some() {
            return;
        }
        let shared = Arc::clone(&self.shared);
        let interval = cleanup_interval();
        *cleanup = Some(tokio::spawn(async move {
            loop {
                tokio::time::sleep(interval).await;
                shared.purge_expired(crate::resolver::now_ms());
            }
        }));
    }

    fn stop_cleanup(&self) {
        let mut cleanup = self
            .cleanup
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(handle) = cleanup.take() {
            handle.abort();
        }
    }

    fn lock(&self) -> MutexGuard<'_, Pooled> {
        self.shared.lock()
    }
}

impl Drop for DotClient {
    fn drop(&mut self) {
        self.stop_cleanup();
        self.lock().streams.clear();
        self.shared.pool.close_all();
    }
}

fn cleanup_interval() -> Duration {
    let idle_ms = TUNING.dot_idle_timeout_ms.max(1);
    Duration::from_millis((idle_ms / 2).max(1) as u64)
}

fn pool_key(host: &str, port: &str) -> String {
    let host = host
        .trim()
        .trim_end_matches('.')
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    format!("{host}:{port}")
}

fn retryable_transport(error: &str) -> bool {
    let error = error.to_ascii_lowercase();
    [
        "early eof",
        "unexpected end of file",
        "connection reset",
        "connection aborted",
        "broken pipe",
        "os error 10053",
        "os error 10054",
        "os error 104",
        "os error 32",
    ]
    .iter()
    .any(|marker| error.contains(marker))
}

async fn exchange(stream: &mut TlsStream<TcpStream>, query: &[u8]) -> Result<Vec<u8>, String> {
    let Some(framed) = encode_length_prefixed(query) else {
        return Err("DoT query exceeds 65535 bytes".to_string());
    };
    stream
        .write_all(&framed)
        .await
        .map_err(|error| format!("DoT write: {error}"))?;

    let mut header = [0u8; 2];
    stream
        .read_exact(&mut header)
        .await
        .map_err(|error| format!("DoT read length: {error}"))?;
    match dot_response_length(&header) {
        Some(DotLength::Valid(length)) => {
            let mut response = vec![0u8; length];
            stream
                .read_exact(&mut response)
                .await
                .map_err(|error| format!("DoT read response: {error}"))?;
            Ok(response)
        }
        Some(DotLength::Invalid(length)) => Err(format!("DoT invalid response length: {length}")),
        None => Err("DoT read length: unreadable header".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transient_transport_failures_are_retryable() {
        assert!(retryable_transport("DoT read length: early eof"));
        assert!(retryable_transport(
            "DoT read response: Connection reset by peer (os error 104)"
        ));
        assert!(retryable_transport(
            "DoT write: An existing connection was forcibly closed by the remote host. (os error 10054)"
        ));
    }

    #[test]
    fn deterministic_failures_are_not_retried() {
        assert!(!retryable_transport(
            "DoT TLS handshake: invalid peer certificate: UnknownIssuer"
        ));
        assert!(!retryable_transport("DoT read response: timed out"));
        assert!(!retryable_transport("DoT invalid response length: 3"));
    }

    #[test]
    fn cleanup_interval_is_half_the_idle_timeout() {
        let expected = (TUNING.dot_idle_timeout_ms / 2).max(1) as u64;
        assert_eq!(cleanup_interval(), Duration::from_millis(expected));
    }

    #[test]
    fn pool_keys_are_scoped_to_the_tls_target_host_and_port() {
        assert_ne!(
            pool_key("a.example", "853"),
            pool_key("b.example", "853"),
            "hosts sharing an address must not share pooled TLS sessions"
        );
        assert_ne!(pool_key("a.example", "853"), pool_key("a.example", "8853"));
        assert_eq!(
            pool_key("DNS.Example.", "853"),
            pool_key("dns.example", "853")
        );
        assert_eq!(pool_key("[::1]", "853"), pool_key("::1", "853"));
    }

    #[test]
    fn purge_expired_clears_idle_metadata_past_the_timeout() {
        let shared = Shared {
            pool: DotPool::new(),
            pooled: Mutex::new(Pooled::default()),
        };
        assert!(shared.pool.release("dns:853", 1, 0));
        shared.purge_expired(TUNING.dot_idle_timeout_ms + 1);
        assert_eq!(shared.pool.len("dns:853"), 0);
    }

    #[tokio::test]
    async fn queries_reuse_pooled_connections_under_the_host_key() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use rustls::pki_types::CertificateDer;

        let now = crate::resolver::now_ms() / 1000;
        let authority = diting_cert_core::ca::CertAuthority::generate(now)
            .expect("mint a CA")
            .authority;
        let issued = authority.issue("127.0.0.1", now).expect("issue leaf");
        let chain =
            rustls_pemfile::certs(&mut std::io::BufReader::new(issued.chain_pem.as_bytes()))
                .collect::<Result<Vec<_>, _>>()
                .expect("parse chain");
        let key =
            rustls_pemfile::private_key(&mut std::io::BufReader::new(issued.key_pem.as_bytes()))
                .expect("parse key")
                .expect("key");
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(authority.ca_der().to_vec()))
            .expect("trust CA");
        let client = DotClient::new(&crate::resolver::UpstreamTrust::from_roots(roots));

        let server_config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .expect("server cert");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port().to_string();
        let accepts = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&accepts);
        let server = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut stream) = acceptor.accept(tcp).await else {
                        return;
                    };
                    loop {
                        let mut header = [0u8; 2];
                        if stream.read_exact(&mut header).await.is_err() {
                            return;
                        }
                        let length = u16::from_be_bytes(header) as usize;
                        let mut query = vec![0u8; length];
                        if stream.read_exact(&mut query).await.is_err() {
                            return;
                        }
                        let Some(framed) = encode_length_prefixed(&query) else {
                            return;
                        };
                        if stream.write_all(&framed).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });

        let dialer = Dialer::new(
            Arc::new(crate::resolver::bootstrap::Bootstrap::new(Arc::new(
                crate::logs::DiscardBootstrapSink,
            ))),
            crate::protect::ProtectorHandle::new(),
        );
        let query = b"dot-query-payload";
        assert_eq!(
            client
                .query(&dialer, "127.0.0.1", &port, query)
                .await
                .expect("first query"),
            query
        );
        assert_eq!(
            client
                .query(&dialer, "127.0.0.1", &port, query)
                .await
                .expect("second query"),
            query
        );
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "the second query reuses the pooled connection"
        );
        assert_eq!(client.idle(&pool_key("127.0.0.1", &port)), 1);
        client.close_all();
        server.abort();
    }

    #[tokio::test]
    async fn idle_cleanup_task_is_started_and_stopped_by_close_all() {
        let trust = crate::resolver::trust::UpstreamTrust::bundled();
        let client = DotClient::new(&trust);
        assert!(client.cleanup.lock().unwrap().is_none());
        client.ensure_cleanup();
        assert!(client.cleanup.lock().unwrap().is_some());
        client.close_all();
        assert!(client.cleanup.lock().unwrap().is_none());
    }
}
