use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use diting_cert_core::ca::{CertAuthority, IssuedLeaf};
use rustls::crypto::ring;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{
    ClientHello, ResolvesServerCert, ServerSessionMemoryCache, StoresServerSessions,
};
use rustls::sign::CertifiedKey;
use rustls::ServerConfig;

pub const ALPN: &[u8] = b"http/1.1";
pub const RENEW_MARGIN_SECS: i64 = 5 * 60;
pub const MAX_CACHED_LEAVES: usize = 512;
pub const MAX_CACHED_CONFIGS: usize = 1024;
pub const MAX_CACHED_SESSIONS: usize = 1024;
pub const MAX_CACHED_LEAF_BYTES: usize = 8 * 1024 * 1024;
const CA_CERT_MODE: u32 = 0o644;
const CA_KEY_MODE: u32 = 0o600;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaStatus {
    Loaded,
    Generated,
    GeneratedUnsaved(String),
    Regenerated(String),
}

impl CaStatus {
    pub fn messages(&self, cert_dir: &str) -> Vec<String> {
        match self {
            CaStatus::Loaded => vec![format!("MITM CA loaded from disk: {cert_dir}")],
            CaStatus::Generated => vec![format!("MITM CA: generated and saved to {cert_dir}")],
            CaStatus::GeneratedUnsaved(error) => {
                vec![format!(
                    "MITM CA: WARNING — failed to save to disk: {error}"
                )]
            }
            CaStatus::Regenerated(error) => vec![
                format!("MITM CA: failed to load from disk ({error}), regenerating..."),
                format!("MITM CA: generated and saved to {cert_dir}"),
            ],
        }
    }
}

struct CachedLeaf {
    key: Arc<CertifiedKey>,
    not_after_unix: i64,
    last_used: u64,
}

type ServerConfigKey = (Option<String>, Vec<Vec<u8>>);

struct ConfigEntry {
    config: Arc<ServerConfig>,
    last_used: u64,
}

#[derive(Default)]
struct ConfigCache {
    entries: HashMap<ServerConfigKey, ConfigEntry>,
    clock: u64,
}

struct HostSessionCache {
    host: String,
    shared: Arc<ServerSessionMemoryCache>,
}

impl HostSessionCache {
    fn scoped(&self, key: &[u8]) -> Vec<u8> {
        let mut scoped = Vec::with_capacity(self.host.len() + 1 + key.len());
        scoped.extend_from_slice(self.host.as_bytes());
        scoped.push(0);
        scoped.extend_from_slice(key);
        scoped
    }
}

impl std::fmt::Debug for HostSessionCache {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HostSessionCache")
            .field("host", &self.host)
            .finish()
    }
}

impl StoresServerSessions for HostSessionCache {
    fn put(&self, key: Vec<u8>, value: Vec<u8>) -> bool {
        let key = self.scoped(&key);
        self.shared.put(key, value)
    }

    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        let key = self.scoped(key);
        self.shared.get(&key)
    }

    fn take(&self, key: &[u8]) -> Option<Vec<u8>> {
        let key = self.scoped(key);
        self.shared.take(&key)
    }

    fn can_cache(&self) -> bool {
        self.shared.can_cache()
    }
}

pub struct CertStore {
    authority: CertAuthority,
    leaves: Mutex<HashMap<String, CachedLeaf>>,
    configs: Mutex<ConfigCache>,
    sessions: Mutex<HashMap<String, Arc<dyn StoresServerSessions>>>,
    session_cache: Arc<ServerSessionMemoryCache>,
    leaf_signing: Option<Arc<dyn rustls::sign::SigningKey>>,
    flights: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    use_clock: AtomicU64,
    minted: Mutex<u64>,
}

impl CertStore {
    pub fn new(authority: CertAuthority) -> CertStore {
        let leaf_signing = authority
            .leaf_key_pem()
            .ok()
            .and_then(|pem| parse_key(&pem).ok())
            .and_then(|key| ring::sign::any_ecdsa_type(&key).ok());
        CertStore {
            authority,
            leaves: Mutex::new(HashMap::new()),
            configs: Mutex::new(ConfigCache::default()),
            sessions: Mutex::new(HashMap::new()),
            session_cache: ServerSessionMemoryCache::new(MAX_CACHED_SESSIONS),
            leaf_signing,
            flights: Mutex::new(HashMap::new()),
            use_clock: AtomicU64::new(0),
            minted: Mutex::new(0),
        }
    }

    pub fn load_or_generate(cert_dir: &str) -> Result<(CertStore, CaStatus), String> {
        let cert_path = Path::new(cert_dir).join(super::CA_CERT_FILE);
        let key_path = Path::new(cert_dir).join(super::CA_KEY_FILE);
        let now = super::now_ms() / 1000;

        let marker = Path::new(cert_dir).join(CA_SAVE_MARKER);
        let marker_exists = marker.is_file();
        let marker_nonce = fs::read_to_string(&marker)
            .ok()
            .map(|text| text.trim().to_string())
            .filter(|text| !text.is_empty());

        let mut failure = None;
        if cert_path.is_file() && key_path.is_file() {
            match load(&cert_path, &key_path, now) {
                Ok(authority) => {
                    cleanup_saved_transaction(
                        &cert_path,
                        &key_path,
                        &marker,
                        marker_nonce.as_deref(),
                    );
                    return Ok((CertStore::new(authority), CaStatus::Loaded));
                }
                Err(error) => failure = Some(error),
            }
        }
        if marker_exists {
            if let Some(nonce) = marker_nonce.as_deref() {
                if let Some(authority) = recover_save_transaction(&cert_path, &key_path, nonce, now)
                {
                    cleanup_saved_transaction(&cert_path, &key_path, &marker, Some(nonce));
                    return Ok((CertStore::new(authority), CaStatus::Loaded));
                }
            }
            cleanup_saved_transaction(&cert_path, &key_path, &marker, marker_nonce.as_deref());
        }

        let generated =
            CertAuthority::generate(now).map_err(|error| format!("generate CA: {error}"))?;
        let authority = generated.authority;
        let ca_pem = authority.ca_pem().to_string();
        let status = match save(
            cert_dir,
            &cert_path,
            &key_path,
            &ca_pem,
            &generated.ca_key_pem,
        ) {
            Ok(()) => match failure {
                Some(error) => CaStatus::Regenerated(error),
                None => CaStatus::Generated,
            },
            Err(error) => CaStatus::GeneratedUnsaved(error),
        };
        Ok((CertStore::new(authority), status))
    }

    pub fn authority(&self) -> &CertAuthority {
        &self.authority
    }

    pub fn ca_pem(&self) -> &str {
        self.authority.ca_pem()
    }

    pub fn cached_len(&self) -> usize {
        self.lock().len()
    }

    pub fn minted_count(&self) -> u64 {
        *self
            .minted
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    pub fn warm(&self, host: &str) -> Result<(), String> {
        self.leaf_for(host, super::now_ms() / 1000).map(|_| ())
    }

    /// Mint and parse a leaf away from Tokio's worker threads before the
    /// synchronous rustls certificate resolver is entered during handshake.
    pub async fn prepare_leaf(self: &Arc<Self>, host: String) -> Result<(), String> {
        let store = Arc::clone(self);
        tokio::task::spawn_blocking(move || store.warm(&host))
            .await
            .map_err(|error| format!("leaf preparation task failed: {error}"))?
    }

    pub fn leaf_for(&self, host: &str, now_unix: i64) -> Result<Arc<CertifiedKey>, String> {
        if host.trim().is_empty() {
            return Err("cannot mint a certificate for an empty host".to_string());
        }
        let flight = {
            let mut flights = self
                .flights
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            Arc::clone(flights.entry(host.to_string()).or_default())
        };
        let _flight = flight.lock().unwrap_or_else(|error| error.into_inner());
        let used = self
            .use_clock
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        {
            let mut cache = self.lock();
            if let Some(cached) = cache.get_mut(host) {
                if now_unix < cached.not_after_unix - RENEW_MARGIN_SECS {
                    cached.last_used = used;
                    let key = Arc::clone(&cached.key);
                    drop(cache);
                    drop(_flight);
                    self.remove_flight(host, &flight);
                    return Ok(key);
                }
                cache.remove(host);
            }
        }
        let issued = match self.authority.issue(host, now_unix) {
            Ok(issued) => issued,
            Err(error) => {
                drop(_flight);
                self.remove_flight(host, &flight);
                return Err(error);
            }
        };
        let not_after_unix = issued.not_after_unix;
        let key = match certified_key(&issued, self.leaf_signing.as_ref()) {
            Ok(key) => Arc::new(key),
            Err(error) => {
                drop(_flight);
                self.remove_flight(host, &flight);
                return Err(error);
            }
        };
        let mut cache = self.lock();
        let new_bytes = key.cert.iter().map(|cert| cert.len()).sum::<usize>();
        cache.retain(|_, leaf| now_unix < leaf.not_after_unix - RENEW_MARGIN_SECS);
        while cache.len() >= MAX_CACHED_LEAVES
            || cached_leaf_bytes(&cache).saturating_add(new_bytes) > MAX_CACHED_LEAF_BYTES
        {
            let Some(oldest) = cache
                .iter()
                .min_by_key(|(_, leaf)| leaf.last_used)
                .map(|(host, _)| host.clone())
            else {
                break;
            };
            cache.remove(&oldest);
        }
        cache.insert(
            host.to_string(),
            CachedLeaf {
                key: Arc::clone(&key),
                not_after_unix,
                last_used: used,
            },
        );
        *self
            .minted
            .lock()
            .unwrap_or_else(|error| error.into_inner()) += 1;
        drop(cache);
        drop(_flight);
        self.remove_flight(host, &flight);
        Ok(key)
    }

    fn remove_flight(&self, host: &str, flight: &Arc<Mutex<()>>) {
        let mut flights = self
            .flights
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if Arc::strong_count(flight) == 2
            && flights
                .get(host)
                .is_some_and(|current| Arc::ptr_eq(current, flight))
        {
            flights.remove(host);
        }
    }

    pub fn server_config(self: &Arc<Self>, default_host: Option<&str>) -> Arc<ServerConfig> {
        self.server_config_for_alpn(default_host, &[b"http/1.1".to_vec()])
    }

    pub fn server_config_for_alpn(
        self: &Arc<Self>,
        default_host: Option<&str>,
        alpn_protocols: &[Vec<u8>],
    ) -> Arc<ServerConfig> {
        let key = (default_host.map(str::to_string), alpn_protocols.to_vec());
        let mut cache = self
            .configs
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        cache.clock = cache.clock.wrapping_add(1);
        let used = cache.clock;
        if let Some(entry) = cache.entries.get_mut(&key) {
            entry.last_used = used;
            return Arc::clone(&entry.config);
        }
        let mut config = ServerConfig::builder_with_provider(super::provider())
            .with_safe_default_protocol_versions()
            .expect("the ring provider supports the default TLS versions")
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(HostResolver {
                store: Arc::clone(self),
                default_host: default_host.map(str::to_string),
            }));
        config.alpn_protocols = key.1.clone();
        let storage_host = key.0.clone().unwrap_or_default();
        config.session_storage = self.session_storage_for(&storage_host);
        let config = Arc::new(config);
        if cache.entries.len() >= MAX_CACHED_CONFIGS {
            if let Some(oldest) = cache
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(old_key, _)| old_key.clone())
            {
                cache.entries.remove(&oldest);
                let still_used = cache.entries.keys().any(|(host, _)| {
                    host.as_deref().unwrap_or("") == oldest.0.as_deref().unwrap_or("")
                });
                if !still_used {
                    self.sessions
                        .lock()
                        .unwrap_or_else(|error| error.into_inner())
                        .remove(oldest.0.as_deref().unwrap_or(""));
                }
            }
        }
        cache.entries.insert(
            key,
            ConfigEntry {
                config: Arc::clone(&config),
                last_used: used,
            },
        );
        config
    }

    fn session_storage_for(&self, host: &str) -> Arc<dyn StoresServerSessions> {
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let storage = sessions.entry(host.to_string()).or_insert_with(|| {
            let store: Arc<dyn StoresServerSessions> = Arc::new(HostSessionCache {
                host: host.to_string(),
                shared: Arc::clone(&self.session_cache),
            });
            store
        });
        Arc::clone(storage)
    }

    pub fn cached_configs_len(&self) -> usize {
        self.configs
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .entries
            .len()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, CachedLeaf>> {
        self.leaves
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }
}

fn cached_leaf_bytes(cache: &HashMap<String, CachedLeaf>) -> usize {
    cache
        .values()
        .flat_map(|leaf| leaf.key.cert.iter())
        .map(|cert| cert.len())
        .sum()
}

struct HostResolver {
    store: Arc<CertStore>,
    default_host: Option<String>,
}

impl std::fmt::Debug for HostResolver {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HostResolver")
            .field("default_host", &self.default_host)
            .field("cached", &self.store.cached_len())
            .finish()
    }
}

impl ResolvesServerCert for HostResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let host = match hello.server_name() {
            Some(name) => name.to_string(),
            None => self.default_host.clone()?,
        };
        self.store.leaf_for(&host, super::now_ms() / 1000).ok()
    }
}

fn load(cert_path: &Path, key_path: &Path, now_unix: i64) -> Result<CertAuthority, String> {
    let cert_pem =
        fs::read_to_string(cert_path).map_err(|error| format!("read CA cert: {error}"))?;
    let key_pem = fs::read_to_string(key_path).map_err(|error| format!("read CA key: {error}"))?;
    CertAuthority::load(&cert_pem, &key_pem, now_unix)
}

const CA_SAVE_MARKER: &str = ".ca-save.txn";

fn sidecar(path: &Path, nonce: &str, tag: &str) -> PathBuf {
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    path.with_file_name(format!("{name}.{nonce}.{tag}"))
}

fn write_file(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    use std::io::Write;
    let mut file = fs::File::create(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    set_mode(path, mode);
    Ok(())
}

fn remove_if_exists(path: &Path) -> bool {
    match fs::remove_file(path) {
        Ok(()) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
        Err(_) => false,
    }
}

fn cleanup_saved_transaction(
    cert_path: &Path,
    key_path: &Path,
    marker: &Path,
    nonce: Option<&str>,
) {
    let _ = fs::remove_file(marker);
    if let Some(nonce) = nonce {
        for tag in ["tmp", "bak"] {
            let _ = fs::remove_file(sidecar(cert_path, nonce, tag));
            let _ = fs::remove_file(sidecar(key_path, nonce, tag));
        }
    }
}

fn recover_save_transaction(
    cert_path: &Path,
    key_path: &Path,
    nonce: &str,
    now_unix: i64,
) -> Option<CertAuthority> {
    let cert_bak = sidecar(cert_path, nonce, "bak");
    let key_bak = sidecar(key_path, nonce, "bak");
    let mut restored = false;
    if cert_bak.is_file() {
        let bytes = fs::read(&cert_bak).ok()?;
        restore_file(cert_path, &bytes, CA_CERT_MODE).ok()?;
        restored = true;
    }
    if key_bak.is_file() {
        let bytes = fs::read(&key_bak).ok()?;
        restore_file(key_path, &bytes, CA_KEY_MODE).ok()?;
        restored = true;
    }
    if !restored || !cert_path.is_file() || !key_path.is_file() {
        return None;
    }
    load(cert_path, key_path, now_unix).ok()
}

fn save(
    cert_dir: &str,
    cert_path: &Path,
    key_path: &Path,
    cert_pem: &str,
    key_pem: &str,
) -> Result<(), String> {
    fs::create_dir_all(cert_dir).map_err(|error| format!("create {cert_dir}: {error}"))?;
    let nonce = format!("{}.{}", std::process::id(), super::now_ms());
    let cert_tmp = sidecar(cert_path, &nonce, "tmp");
    let key_tmp = sidecar(key_path, &nonce, "tmp");
    let cert_bak = sidecar(cert_path, &nonce, "bak");
    let key_bak = sidecar(key_path, &nonce, "bak");
    let marker = Path::new(cert_dir).join(CA_SAVE_MARKER);
    let old_cert = fs::read(cert_path).ok();
    let old_key = fs::read(key_path).ok();
    let result = (|| {
        write_file(&cert_tmp, cert_pem.as_bytes(), CA_CERT_MODE)
            .map_err(|error| format!("write CA cert: {error}"))?;
        write_file(&key_tmp, key_pem.as_bytes(), CA_KEY_MODE)
            .map_err(|error| format!("write CA key: {error}"))?;
        if let Some(bytes) = old_cert.as_deref() {
            write_file(&cert_bak, bytes, CA_CERT_MODE)
                .map_err(|error| format!("backup CA cert: {error}"))?;
        }
        if let Some(bytes) = old_key.as_deref() {
            write_file(&key_bak, bytes, CA_KEY_MODE)
                .map_err(|error| format!("backup CA key: {error}"))?;
        }
        write_file(&marker, nonce.as_bytes(), 0o600)
            .map_err(|error| format!("write CA marker: {error}"))?;
        atomic_replace(&key_tmp, key_path).map_err(|error| format!("rename CA key: {error}"))?;
        atomic_replace(&cert_tmp, cert_path).map_err(|error| format!("rename CA cert: {error}"))?;
        Ok::<(), String>(())
    })();
    if result.is_err() {
        let restored_key = match old_key.as_deref() {
            Some(bytes) => restore_file(key_path, bytes, CA_KEY_MODE).is_ok(),
            None => remove_if_exists(key_path),
        };
        let restored_cert = match old_cert.as_deref() {
            Some(bytes) => restore_file(cert_path, bytes, CA_CERT_MODE).is_ok(),
            None => remove_if_exists(cert_path),
        };
        if restored_key && restored_cert {
            cleanup_saved_transaction(cert_path, key_path, &marker, Some(nonce.as_str()));
        } else {
            let _ = fs::remove_file(&cert_tmp);
            let _ = fs::remove_file(&key_tmp);
        }
        return result;
    }
    cleanup_saved_transaction(cert_path, key_path, &marker, Some(nonce.as_str()));
    result
}

fn restore_file(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    let nonce = format!("{}.{}", std::process::id(), super::now_ms());
    let temp = sidecar(path, &nonce, "restore");
    write_file(&temp, bytes, mode)?;
    let result = atomic_replace(&temp, path);
    let _ = fs::remove_file(&temp);
    result
}

fn atomic_replace(from: &Path, to: &Path) -> std::io::Result<()> {
    fs::rename(from, to)
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) {}

fn certified_key(
    issued: &IssuedLeaf,
    shared: Option<&Arc<dyn rustls::sign::SigningKey>>,
) -> Result<CertifiedKey, String> {
    let chain = parse_certs(&issued.chain_pem)?;
    if chain.is_empty() {
        return Err("minted chain is empty".to_string());
    }
    let signing = match shared {
        Some(signing) => Arc::clone(signing),
        None => {
            let key = parse_key(&issued.key_pem)?;
            ring::sign::any_ecdsa_type(&key)
                .map_err(|error| format!("minted leaf key is not usable for signing: {error}"))?
        }
    };
    Ok(CertifiedKey::new(chain, signing))
}

fn parse_certs(pem: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    let certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut std::io::BufReader::new(pem.as_bytes()))
            .filter_map(Result::ok)
            .collect();
    if certs.is_empty() {
        return Err("no CERTIFICATE block in the minted chain".to_string());
    }
    Ok(certs)
}

fn parse_key(pem: &str) -> Result<PrivateKeyDer<'static>, String> {
    rustls_pemfile::private_key(&mut std::io::BufReader::new(pem.as_bytes()))
        .map_err(|error| format!("cannot read the minted leaf key: {error}"))?
        .ok_or_else(|| "no PRIVATE KEY block in the minted leaf".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> String {
        let dir = std::env::temp_dir().join(format!(
            "diting-mitm-cert-{name}-{}-{}",
            std::process::id(),
            super::super::now_ms()
        ));
        dir.to_string_lossy().into_owned()
    }

    fn store() -> Arc<CertStore> {
        Arc::new(CertStore::new(
            CertAuthority::generate(super::super::now_ms() / 1000)
                .expect("mint a CA")
                .authority,
        ))
    }

    #[test]
    fn a_generated_ca_is_written_and_reloaded() {
        let dir = scratch("persist");
        let (first, status) = CertStore::load_or_generate(&dir).expect("generate");
        assert_eq!(status, CaStatus::Generated);
        assert!(Path::new(&dir).join(super::super::CA_CERT_FILE).is_file());
        assert!(Path::new(&dir).join(super::super::CA_KEY_FILE).is_file());
        let ca_pem = first.ca_pem().to_string();

        let (second, status) = CertStore::load_or_generate(&dir).expect("reload");
        assert_eq!(status, CaStatus::Loaded);
        assert_eq!(second.ca_pem(), ca_pem, "the installed root survives");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_unreadable_pair_is_regenerated() {
        let dir = scratch("regenerate");
        fs::create_dir_all(&dir).expect("create");
        fs::write(Path::new(&dir).join(super::super::CA_CERT_FILE), "junk\n").expect("write");
        fs::write(Path::new(&dir).join(super::super::CA_KEY_FILE), "junk\n").expect("write");
        let (store, status) = CertStore::load_or_generate(&dir).expect("regenerate");
        assert!(matches!(status, CaStatus::Regenerated(_)), "{status:?}");
        assert!(!store.ca_pem().is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_host_is_minted_once_then_served_from_the_cache() {
        let store = store();
        let now = super::super::now_ms() / 1000;
        let first = store.leaf_for("example.test", now).expect("mint");
        let second = store.leaf_for("example.test", now + 60).expect("hit");
        assert!(Arc::ptr_eq(&first, &second), "the cached leaf is reused");
        assert_eq!(store.minted_count(), 1);
        assert_eq!(store.cached_len(), 1);
    }

    #[test]
    fn concurrent_requests_for_one_host_share_a_single_mint() {
        let store = store();
        let now = super::super::now_ms() / 1000;
        let workers: Vec<_> = (0..8)
            .map(|_| {
                let store = Arc::clone(&store);
                std::thread::spawn(move || store.leaf_for("parallel.test", now).expect("mint"))
            })
            .collect();
        let leaves: Vec<_> = workers
            .into_iter()
            .map(|worker| worker.join().expect("worker"))
            .collect();
        assert!(leaves.iter().all(|leaf| Arc::ptr_eq(&leaves[0], leaf)));
        assert_eq!(store.minted_count(), 1);
    }

    #[test]
    fn a_leaf_is_renewed_five_minutes_before_it_expires() {
        let store = store();
        let now = super::super::now_ms() / 1000;
        let first = store.leaf_for("example.test", now).expect("mint");
        let not_after = now + diting_cert_core::ca::LEAF_VALIDITY_AFTER_SECS;
        let renewed = store
            .leaf_for("example.test", not_after - RENEW_MARGIN_SECS + 1)
            .expect("renew");
        assert!(!Arc::ptr_eq(&first, &renewed));
        assert_eq!(store.minted_count(), 2);
    }

    #[test]
    fn an_empty_host_fails_closed() {
        let store = store();
        assert!(store.leaf_for("", super::super::now_ms() / 1000).is_err());
        assert_eq!(store.cached_len(), 0);
    }

    #[test]
    fn the_chain_carries_the_leaf_and_the_root() {
        let store = store();
        let key = store
            .leaf_for("example.test", super::super::now_ms() / 1000)
            .expect("mint");
        assert_eq!(key.cert.len(), 2, "leaf then root, like tls.X509KeyPair");
        assert_eq!(key.cert[1].as_ref(), store.authority().ca_der());
    }

    #[test]
    fn the_cache_stays_bounded() {
        let store = store();
        let now = super::super::now_ms() / 1000;
        for index in 0..(MAX_CACHED_LEAVES + 8) {
            store
                .leaf_for(&format!("host{index}.test"), now)
                .expect("mint");
        }
        assert!(
            store.cached_len() <= MAX_CACHED_LEAVES,
            "cache grew to {}",
            store.cached_len()
        );
    }

    #[test]
    fn the_server_config_offers_http11_only() {
        let store = store();
        let config = store.server_config(Some("flow.test"));
        assert_eq!(config.alpn_protocols, vec![b"http/1.1".to_vec()]);
    }

    #[test]
    fn server_configs_are_cached_by_host_and_alpn() {
        let store = store();
        let alpn = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let first = store.server_config_for_alpn(Some("flow.test"), &alpn);
        let second = store.server_config_for_alpn(Some("flow.test"), &alpn);
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(first.alpn_protocols, alpn);
    }
    #[test]
    fn different_hosts_are_minted_without_blocking_each_other() {
        let store = store();
        let now = super::super::now_ms() / 1000;
        let hosts: Vec<String> = (0..8)
            .map(|index| format!("parallel-{index}.test"))
            .collect();
        let workers: Vec<_> = hosts
            .iter()
            .cloned()
            .map(|host| {
                let store = Arc::clone(&store);
                std::thread::spawn(move || store.leaf_for(&host, now).expect("mint"))
            })
            .collect();
        for worker in workers {
            worker.join().expect("worker");
        }
        assert_eq!(store.minted_count(), hosts.len() as u64);
        assert_eq!(store.cached_len(), hosts.len());
    }

    #[test]
    fn a_crashed_key_replacement_is_rolled_back_from_the_save_marker() {
        let dir = scratch("txn-rollback");
        let (first, status) = CertStore::load_or_generate(&dir).expect("generate");
        assert_eq!(status, CaStatus::Generated);
        let cert_path = Path::new(&dir).join(super::super::CA_CERT_FILE);
        let key_path = Path::new(&dir).join(super::super::CA_KEY_FILE);
        let original_cert = fs::read(&cert_path).expect("read cert");
        let original_key = fs::read(&key_path).expect("read key");
        let original_pem = first.ca_pem().to_string();

        let other = CertAuthority::generate(super::super::now_ms() / 1000).expect("other CA");
        let nonce = "crashed.txn";
        fs::write(sidecar(&cert_path, nonce, "bak"), &original_cert).expect("cert backup");
        fs::write(sidecar(&key_path, nonce, "bak"), &original_key).expect("key backup");
        fs::write(Path::new(&dir).join(CA_SAVE_MARKER), nonce).expect("marker");
        fs::write(&key_path, &other.ca_key_pem).expect("replace key before crash");

        let (recovered, status) = CertStore::load_or_generate(&dir).expect("recover");
        assert_eq!(status, CaStatus::Loaded);
        assert_eq!(
            recovered.ca_pem(),
            original_pem,
            "the installed CA survives the crash"
        );
        assert_eq!(fs::read(&cert_path).expect("cert restored"), original_cert);
        assert_eq!(fs::read(&key_path).expect("key restored"), original_key);
        assert!(!Path::new(&dir).join(CA_SAVE_MARKER).exists());
        assert!(!sidecar(&cert_path, nonce, "bak").exists());
        assert!(!sidecar(&key_path, nonce, "bak").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_committed_pair_with_a_leftover_marker_is_kept() {
        let dir = scratch("txn-committed");
        let (first, _) = CertStore::load_or_generate(&dir).expect("generate");
        let cert_path = Path::new(&dir).join(super::super::CA_CERT_FILE);
        let key_path = Path::new(&dir).join(super::super::CA_KEY_FILE);
        let nonce = "committed.txn";
        fs::write(sidecar(&cert_path, nonce, "bak"), b"old cert").expect("stale backup");
        fs::write(sidecar(&key_path, nonce, "bak"), b"old key").expect("stale backup");
        fs::write(Path::new(&dir).join(CA_SAVE_MARKER), nonce).expect("marker");
        let (reloaded, status) = CertStore::load_or_generate(&dir).expect("reload");
        assert_eq!(status, CaStatus::Loaded);
        assert_eq!(reloaded.ca_pem(), first.ca_pem());
        assert!(!Path::new(&dir).join(CA_SAVE_MARKER).exists());
        assert!(!sidecar(&cert_path, nonce, "bak").exists());
        assert!(!sidecar(&key_path, nonce, "bak").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_crashed_first_save_cleans_the_marker_and_regenerates() {
        let dir = scratch("txn-first");
        fs::create_dir_all(&dir).expect("create");
        let key_path = Path::new(&dir).join(super::super::CA_KEY_FILE);
        fs::write(&key_path, "partial").expect("partial key");
        fs::write(Path::new(&dir).join(CA_SAVE_MARKER), "first.txn").expect("marker");
        let (store, status) = CertStore::load_or_generate(&dir).expect("generate");
        assert_eq!(status, CaStatus::Generated);
        assert!(!store.ca_pem().is_empty());
        assert!(!Path::new(&dir).join(CA_SAVE_MARKER).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_mismatched_cert_and_key_pair_is_regenerated() {
        let first_dir = scratch("pair-first");
        let second_dir = scratch("pair-second");
        let (first, _) = CertStore::load_or_generate(&first_dir).expect("first CA");
        let (second, _) = CertStore::load_or_generate(&second_dir).expect("second CA");
        fs::copy(
            Path::new(&second_dir).join(super::super::CA_KEY_FILE),
            Path::new(&first_dir).join(super::super::CA_KEY_FILE),
        )
        .expect("overwrite key with a different CA");
        let first_pem = first.ca_pem().to_string();
        let (repaired, status) = CertStore::load_or_generate(&first_dir).expect("repair");
        assert!(matches!(status, CaStatus::Regenerated(_)), "{status:?}");
        assert_ne!(repaired.ca_pem(), first_pem);
        assert_ne!(second.ca_pem(), repaired.ca_pem());
        let (_, reloaded) = CertStore::load_or_generate(&first_dir).expect("reload");
        assert_eq!(reloaded, CaStatus::Loaded);
        let _ = fs::remove_dir_all(&first_dir);
        let _ = fs::remove_dir_all(&second_dir);
    }

    #[test]
    fn configs_for_one_host_share_session_storage_and_respect_the_lru() {
        let store = store();
        let h1 = store.server_config_for_alpn(Some("resume.test"), &[b"http/1.1".to_vec()]);
        let h2 = store.server_config_for_alpn(Some("resume.test"), &[b"h2".to_vec()]);
        assert!(Arc::ptr_eq(&h1.session_storage, &h2.session_storage));
        let other = store.server_config_for_alpn(Some("other.test"), &[b"http/1.1".to_vec()]);
        assert!(!Arc::ptr_eq(&h1.session_storage, &other.session_storage));

        let first = store.server_config_for_alpn(Some("lru-0.test"), &[b"http/1.1".to_vec()]);
        for index in 1..MAX_CACHED_CONFIGS {
            let host = format!("lru-{index}.test");
            store.server_config_for_alpn(Some(&host), &[b"http/1.1".to_vec()]);
        }
        assert_eq!(store.cached_configs_len(), MAX_CACHED_CONFIGS);
        let extra = store.server_config_for_alpn(Some("lru-extra.test"), &[b"http/1.1".to_vec()]);
        assert!(store.cached_configs_len() <= MAX_CACHED_CONFIGS);
        let again = store.server_config_for_alpn(Some("lru-0.test"), &[b"http/1.1".to_vec()]);
        assert!(
            !Arc::ptr_eq(&first, &again),
            "the oldest config was evicted"
        );
        assert!(!Arc::ptr_eq(&first, &extra));
    }

    #[tokio::test]
    async fn a_client_can_resume_a_tls_session_with_the_same_leaf_config() {
        let store = store();
        let config = store.server_config_for_alpn(Some("resume.test"), &[b"http/1.1".to_vec()]);
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(store.authority().ca_der().to_vec()))
            .expect("trust the test CA");
        let mut client = rustls::ClientConfig::builder_with_provider(super::super::provider())
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        client.resumption = rustls::client::Resumption::in_memory_sessions(256);
        let client = Arc::new(client);
        assert!(!exchange(config.clone(), client.clone(), "resume.test").await);
        assert!(
            exchange(config, client, "resume.test").await,
            "the second handshake resumes the cached session"
        );
    }

    async fn exchange(
        server: Arc<ServerConfig>,
        client: Arc<rustls::ClientConfig>,
        host: &str,
    ) -> bool {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let acceptor = tokio_rustls::TlsAcceptor::from(server);
        let server_task = tokio::spawn(async move {
            let mut stream = acceptor.accept(server_io).await.expect("server handshake");
            let mut byte = [0u8; 1];
            stream.read_exact(&mut byte).await.expect("read ping");
            stream.write_all(b"p").await.expect("write pong");
            let _ = stream.shutdown().await;
        });
        let connector = tokio_rustls::TlsConnector::from(client);
        let name = rustls::pki_types::ServerName::try_from(host.to_string()).expect("name");
        let mut stream = connector
            .connect(name, client_io)
            .await
            .expect("client handshake");
        stream.write_all(b"x").await.expect("write ping");
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await.expect("read pong");
        assert_eq!(reply, b"p");
        let resumed = stream.get_ref().1.handshake_kind() == Some(rustls::HandshakeKind::Resumed);
        server_task.await.expect("server task");
        resumed
    }
}
