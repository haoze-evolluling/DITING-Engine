use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use der::Decode;
use rustls::client::ResolvesClientCert;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, SignatureScheme};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;
use x509_cert::ext::pkix::certpolicy::CertificatePolicies;
use x509_cert::Certificate;

use crate::resolver::UpstreamTrust;

pub struct UpstreamFacts {
    pub stream: TlsStream<TcpStream>,
    pub client_cert_requested: bool,
    pub extended_validation: bool,
    pub peer_leaf: Option<CertificateDer<'static>>,
    pub negotiated_alpn: Option<Vec<u8>>,
}

pub struct UpstreamTls {
    config: Arc<ClientConfig>,
    configs: Mutex<HashMap<Vec<Vec<u8>>, Arc<ClientConfig>>>,
}

impl UpstreamTls {
    pub fn new(trust: &UpstreamTrust) -> UpstreamTls {
        let mut config = (*trust.client_config(&[])).clone();
        config.alpn_protocols = Vec::new();
        config.resumption = rustls::client::Resumption::in_memory_sessions(256);
        config.client_auth_cert_resolver = Arc::new(NoClientCertificate {
            requested: Arc::new(AtomicBool::new(false)),
        });
        let config = Arc::new(config);
        let mut configs = HashMap::new();
        configs.insert(Vec::new(), Arc::clone(&config));
        UpstreamTls {
            config,
            configs: Mutex::new(configs),
        }
    }

    pub fn config(&self) -> Arc<ClientConfig> {
        Arc::clone(&self.config)
    }

    /// Cached base `ClientConfig` for an ALPN offer. Connections clone this
    /// template and install a per-connection client-certificate observer.
    pub fn config_for_alpn(&self, alpn_protocols: &[Vec<u8>]) -> Arc<ClientConfig> {
        let key = alpn_protocols.to_vec();
        let mut configs = self
            .configs
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(config) = configs.get(&key) {
            return Arc::clone(config);
        }
        let mut config = (*self.config).clone();
        config.alpn_protocols = key.clone();
        let config = Arc::new(config);
        configs.insert(key, Arc::clone(&config));
        config
    }

    pub async fn connect(&self, host: &str, tcp: TcpStream) -> Result<UpstreamFacts, String> {
        self.connect_with_alpn(host, tcp, &[]).await
    }

    pub async fn connect_with_alpn(
        &self,
        host: &str,
        tcp: TcpStream,
        alpn_protocols: &[Vec<u8>],
    ) -> Result<UpstreamFacts, String> {
        let server_name = ServerName::try_from(host.to_string())
            .map_err(|error| format!("upstream host '{host}' is not a TLS server name: {error}"))?;
        let requested = Arc::new(AtomicBool::new(false));
        let template = self.config_for_alpn(alpn_protocols);
        let mut config = (*template).clone();
        config.client_auth_cert_resolver = Arc::new(NoClientCertificate {
            requested: Arc::clone(&requested),
        });
        let stream = TlsConnector::from(Arc::new(config))
            .connect(server_name, tcp)
            .await
            .map_err(|error| {
                let prefix = if requested.load(Ordering::SeqCst) {
                    "client-certificate (mTLS) request: "
                } else {
                    ""
                };
                format!("{prefix}upstream TLS handshake with {host}: {error}")
            })?;

        let (_, session) = stream.get_ref();
        let peer_leaf = session
            .peer_certificates()
            .and_then(|certs| certs.first())
            .map(|cert| cert.to_owned());
        let extended_validation = peer_leaf
            .as_ref()
            .is_some_and(|leaf| is_extended_validation(leaf.as_ref()));
        let negotiated_alpn = session.alpn_protocol().map(ToOwned::to_owned);
        Ok(UpstreamFacts {
            stream,
            client_cert_requested: requested.load(Ordering::SeqCst),
            extended_validation,
            peer_leaf,
            negotiated_alpn,
        })
    }
}

#[derive(Debug)]
struct NoClientCertificate {
    requested: Arc<AtomicBool>,
}

impl ResolvesClientCert for NoClientCertificate {
    fn resolve(
        &self,
        _acceptable_issuers: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        self.requested.store(true, Ordering::SeqCst);
        None
    }

    fn has_certs(&self) -> bool {
        true
    }
}

pub fn is_extended_validation(cert_der: &[u8]) -> bool {
    let Ok(certificate) = Certificate::from_der(cert_der) else {
        return false;
    };
    let Some(policies) = certificate
        .tbs_certificate()
        .extensions()
        .and_then(|extensions| {
            extensions
                .iter()
                .find(|extension| {
                    extension.extn_id == const_oid::db::rfc5280::ID_CE_CERTIFICATE_POLICIES
                })
                .cloned()
        })
    else {
        return false;
    };
    let Ok(decoded) = CertificatePolicies::from_der(policies.extn_value.as_bytes()) else {
        return false;
    };
    let oids: Vec<String> = decoded
        .0
        .iter()
        .map(|policy| policy.policy_identifier.to_string())
        .collect();
    let references: Vec<&str> = oids.iter().map(String::as_str).collect();
    diting_cert_core::ev::is_extended_validation(&references)
}

#[cfg(test)]
mod tests {
    use super::*;
    use diting_cert_core::ca::CertAuthority;

    #[test]
    fn the_upstream_config_offers_no_alpn() {
        let tls = UpstreamTls::new(&UpstreamTrust::from_roots(rustls::RootCertStore::empty()));
        assert!(tls.config().alpn_protocols.is_empty());
    }

    async fn handshake(
        trust: &UpstreamTrust,
        host: &str,
        server_config: Arc<rustls::ServerConfig>,
    ) -> Result<UpstreamFacts, String> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("addr");
        let acceptor = tokio_rustls::TlsAcceptor::from(server_config);
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let _ = acceptor.accept(stream).await;
        });
        let tcp = TcpStream::connect(address).await.expect("connect");
        let result = UpstreamTls::new(trust).connect(host, tcp).await;
        server.abort();
        result
    }

    #[tokio::test]
    async fn upstream_tls_applies_configured_certificate_pins() {
        let now = super::super::now_ms() / 1000;
        let authority = CertAuthority::generate(now).expect("mint a CA").authority;
        let issued = authority.issue("pinned.test", now).expect("issue leaf");
        let chain =
            rustls_pemfile::certs(&mut std::io::BufReader::new(issued.chain_pem.as_bytes()))
                .collect::<Result<Vec<_>, _>>()
                .expect("parse chain");
        let key =
            rustls_pemfile::private_key(&mut std::io::BufReader::new(issued.key_pem.as_bytes()))
                .expect("parse key")
                .expect("key");
        let pin = diting_engine_core::resolver::pin::certificate_pin(chain[0].as_ref())
            .expect("leaf pin");
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(chain.last().expect("chain").clone())
            .expect("trust the CA");
        let base = UpstreamTrust::from_roots(roots);
        let matching = base.with_pin_hashes([("pinned.test", pin)]);
        let mismatched = base.with_pin_hashes([("pinned.test", [0u8; 32])]);
        let server_config = Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .expect("server cert"),
        );

        assert!(
            handshake(&matching, "pinned.test", Arc::clone(&server_config))
                .await
                .is_ok(),
            "a matching pin must allow the handshake"
        );
        let error = handshake(&mismatched, "pinned.test", server_config)
            .await
            .err()
            .expect("a mismatched pin must fail the handshake");
        assert!(error.contains("certificate pin mismatch"), "{error}");
    }

    #[test]
    fn a_plain_leaf_is_not_extended_validation() {
        let authority = CertAuthority::generate(super::super::now_ms() / 1000)
            .expect("mint a CA")
            .authority;
        let leaf = authority
            .issue("plain.test", super::super::now_ms() / 1000)
            .expect("mint a leaf");
        let der = leaf_der(&leaf.chain_pem);
        assert!(!der.is_empty(), "the minted chain parses");
        assert!(!is_extended_validation(&der));
    }

    fn leaf_der(chain_pem: &str) -> Vec<u8> {
        rustls_pemfile::certs(&mut std::io::BufReader::new(chain_pem.as_bytes()))
            .filter_map(Result::ok)
            .next()
            .map(|cert| cert.as_ref().to_vec())
            .unwrap_or_default()
    }

    #[test]
    fn garbage_is_never_extended_validation() {
        assert!(!is_extended_validation(b"not a certificate"));
        assert!(!is_extended_validation(&[]));
    }
}
