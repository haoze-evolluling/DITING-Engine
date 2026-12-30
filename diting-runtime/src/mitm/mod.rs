mod activity;
pub mod cancel;
pub mod cert;
pub mod filter;
pub mod handler;
pub mod http;
pub mod inject;
pub mod limits;
pub mod local;
pub mod privacy;
mod relay_peek;
pub mod scriptlets;
pub mod session;
pub mod settings;
pub mod stream;
pub mod upstream;

use std::sync::{Arc, RwLock};

use tokio::sync::watch;

use crate::resolver::UpstreamTrust;

pub use cancel::Cancel;
pub use cert::{CaStatus, CertStore};
pub use filter::Filter;
pub use settings::{HttpLogSink, MitmSettings};
pub use upstream::UpstreamTls;

pub const CA_CERT_FILE: &str = "ca.crt";
pub const CA_KEY_FILE: &str = "ca.key";
pub const BLACKLIST_FILE: &str = "mitm_blacklist.txt";

pub struct Mitm {
    certs: Arc<CertStore>,
    filter: Arc<Filter>,
    upstream: Arc<UpstreamTls>,
    blacklist_path: String,
    close: watch::Sender<bool>,
    sessions: Arc<limits::SessionLimiter>,
}

impl Mitm {
    pub fn start(cert_dir: &str, trust: &UpstreamTrust) -> Result<(Mitm, Vec<String>), String> {
        let (certs, status) = CertStore::load_or_generate(cert_dir)?;
        let certs = Arc::new(certs);
        let filter = Arc::new(Filter::new());
        let blacklist_path = format!("{cert_dir}/{BLACKLIST_FILE}");
        let loaded = filter.load_persistent(&blacklist_path, now_ms());
        let upstream = Arc::new(UpstreamTls::new(trust));
        let mut messages = status.messages(cert_dir);
        messages.push(format!(
            "MITM Filter: persistent blacklist at {blacklist_path} ({loaded} active entries loaded)"
        ));
        let asset_host = diting_cosmetic_core::local::ASSET_HOST;
        match certs.warm(asset_host) {
            Ok(()) => messages.push(format!(
                "Local asset server: cert for {asset_host} pre-generated"
            )),
            Err(error) => {
                messages.push(format!("Local asset server: cert pre-gen failed: {error}"))
            }
        }
        let (close, _) = watch::channel(false);
        Ok((
            Mitm {
                certs,
                filter,
                upstream,
                blacklist_path,
                close,
                sessions: limits::SessionLimiter::new(),
            },
            messages,
        ))
    }

    pub fn try_enter_session(
        self: &Arc<Self>,
        max_sessions: usize,
    ) -> Option<limits::SessionPermit> {
        self.sessions.try_enter(max_sessions)
    }

    pub fn active_sessions(&self) -> usize {
        self.sessions.active()
    }

    pub fn certs(&self) -> &Arc<CertStore> {
        &self.certs
    }

    pub fn filter(&self) -> &Arc<Filter> {
        &self.filter
    }

    pub fn upstream(&self) -> &Arc<UpstreamTls> {
        &self.upstream
    }

    pub fn subscribe_close(&self) -> watch::Receiver<bool> {
        self.close.subscribe()
    }

    pub fn is_closed(&self) -> bool {
        *self.close.borrow()
    }

    /// Cancels every connection still owned by this MITM session.
    pub fn close(&self) {
        let _ = self.close.send(true);
    }

    pub fn ca_pem(&self) -> String {
        self.certs.ca_pem().to_string()
    }

    pub fn blacklist_path(&self) -> &str {
        &self.blacklist_path
    }

    pub fn set_host_list(&self, content: &str) -> Result<usize, String> {
        self.filter.set_host_list(content)
    }

    pub fn set_host_list_detailed(&self, content: &str) -> diting_mitm_core::HostListUpdate {
        self.filter.set_host_list_detailed(content)
    }

    pub fn filter_stats(&self) -> diting_mitm_core::FilterStats {
        self.filter.stats()
    }

    pub fn diagnostics(&self) -> diting_mitm_core::FilterDiagnostics {
        self.filter.diagnostics()
    }
}

pub fn now_ms() -> i64 {
    crate::engine::now_ms()
}

pub struct MitmState {
    session: RwLock<Option<Arc<Mitm>>>,
    settings: MitmSettings,
}

impl Default for MitmState {
    fn default() -> Self {
        Self::new()
    }
}

impl MitmState {
    pub fn new() -> Self {
        Self {
            session: RwLock::new(None),
            settings: MitmSettings::new(),
        }
    }

    pub fn settings(&self) -> &MitmSettings {
        &self.settings
    }

    pub fn session(&self) -> Option<Arc<Mitm>> {
        self.session
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    pub fn active(&self) -> bool {
        self.session
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .is_some()
    }

    /// Replace the host/port interception scope for the active session.
    /// Existing sessions keep their current stream and observe the new scope
    /// on their next interception decision.
    pub fn set_host_list(&self, content: &str) -> Result<usize, String> {
        self.session()
            .ok_or_else(|| "MITM session is not active".to_string())?
            .set_host_list(content)
    }

    pub fn set_host_list_detailed(
        &self,
        content: &str,
    ) -> Result<diting_mitm_core::HostListUpdate, String> {
        self.session()
            .ok_or_else(|| "MITM session is not active".to_string())
            .map(|session| session.set_host_list_detailed(content))
    }

    pub fn filter_stats(&self) -> Option<diting_mitm_core::FilterStats> {
        self.session().map(|session| session.filter_stats())
    }

    pub fn set_limits_json(&self, payload: &str) -> Result<(), String> {
        self.settings.set_limits_json(payload)
    }

    pub fn set_memory_pressure(&self, pressure: limits::MemoryPressure) {
        self.settings.set_memory_pressure(pressure);
    }

    pub fn diagnostics(&self) -> Option<diting_mitm_core::FilterDiagnostics> {
        self.session().map(|session| session.diagnostics())
    }

    pub fn start(&self, cert_dir: &str, trust: &UpstreamTrust) -> (String, Vec<String>) {
        match Mitm::start(cert_dir, trust) {
            Ok((mitm, messages)) => {
                let pem = mitm.ca_pem();
                let mut slot = self
                    .session
                    .write()
                    .unwrap_or_else(|error| error.into_inner());
                if let Some(previous) = slot.take() {
                    previous.close();
                }
                *slot = Some(Arc::new(mitm));
                (pem, messages)
            }
            Err(error) => (
                String::new(),
                vec![format!("StartStackMitm: cert manager init failed: {error}")],
            ),
        }
    }

    pub fn stop(&self) {
        let session = self
            .session
            .write()
            .unwrap_or_else(|error| error.into_inner())
            .take();
        if let Some(mitm) = session {
            mitm.close();
        }
    }
}

pub fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

pub fn ca_pem_from(cert_dir: &str) -> String {
    std::fs::read_to_string(std::path::Path::new(cert_dir).join(CA_CERT_FILE)).unwrap_or_default()
}
