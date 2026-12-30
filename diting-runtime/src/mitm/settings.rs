use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use diting_cosmetic_core::{normalize_host, DomainRules, RuleSet, Rules};
use diting_request_core::match_rule;
use diting_request_core::rule_index::RuleIndex;
use diting_request_core::rules::{normalize_all, Rule};

use crate::mitm::limits::{MemoryPressure, MitmLimits, TransformLimiter};
use crate::mitm::privacy::RemoveParamStore;
use crate::mitm::scriptlets::{scriptlet_tag, ScriptletStore};

pub trait HttpLogSink: Send + Sync + 'static {
    fn event(&self, package: &str, authority: &str, protocol: &str, outcome: &str, rule: &str);
}

/// One immutable configuration version. Every request/session captures this
/// snapshot once so rule updates never mix old and new settings mid-flight.
#[derive(Clone)]
pub struct SettingsSnapshot {
    pub cosmetic: Arc<RuleSet>,
    pub requests: Arc<Vec<Rule>>,
    request_index: Arc<RuleIndex>,
    pub scriptlets: Arc<ScriptletStore>,
    pub remove_params: Arc<RemoveParamStore>,
    pub enabled_alpn: Arc<Vec<Vec<u8>>>,
    pub limits: MitmLimits,
    pub transforms: Arc<TransformLimiter>,
    pub cosmetic_payload_bytes: u64,
    http_log: Option<Arc<dyn HttpLogSink>>,
}

impl SettingsSnapshot {
    pub fn cosmetic_rules_empty(&self) -> bool {
        self.cosmetic.is_empty()
    }

    pub fn scriptlet_rules_empty(&self) -> bool {
        self.scriptlets.is_empty()
    }

    pub fn scriptlet_script(&self, host: &str) -> String {
        self.scriptlets.script_for(host)
    }

    pub fn scriptlet_tag(&self, host: &str) -> Option<String> {
        if self.scriptlet_rules_empty() || !self.scriptlets.has_rules_for(host) {
            return None;
        }
        Some(scriptlet_tag(host, diting_cosmetic_core::local::ASSET_HOST))
    }

    pub fn request_decision(
        &self,
        scheme: &str,
        host: &str,
        path: &str,
    ) -> Option<match_rule::Decision> {
        if self.requests.is_empty() {
            return None;
        }
        Some(self.request_index.decide(scheme, host, path))
    }

    pub fn http_log(&self) -> Option<Arc<dyn HttpLogSink>> {
        self.http_log.clone()
    }

    pub fn log_http(
        &self,
        package: &str,
        authority: &str,
        protocol: &str,
        outcome: &str,
        rule: &str,
    ) {
        let Some(sink) = &self.http_log else {
            return;
        };
        let package = if package.is_empty() {
            "unknown"
        } else {
            package
        };
        sink.event(package, authority, protocol, outcome, rule);
    }
}

pub struct MitmSettings {
    snapshot: RwLock<Arc<SettingsSnapshot>>,
    transforms: Arc<TransformLimiter>,
}

pub const DEFAULT_ALPN: [&[u8]; 2] = [b"h2", b"http/1.1"];
pub const ALPN_H2: &[u8] = b"h2";
pub const ALPN_HTTP1: &[u8] = b"http/1.1";

impl Default for MitmSettings {
    fn default() -> Self {
        Self::new()
    }
}

impl MitmSettings {
    pub fn new() -> Self {
        let transforms = TransformLimiter::new();
        let snapshot = SettingsSnapshot {
            cosmetic: Arc::new(RuleSet::Empty),
            requests: Arc::new(Vec::new()),
            request_index: Arc::new(RuleIndex::default()),
            scriptlets: Arc::new(ScriptletStore::default()),
            remove_params: Arc::new(RemoveParamStore::default()),
            enabled_alpn: Arc::new(default_alpn()),
            limits: MitmLimits::default(),
            transforms: Arc::clone(&transforms),
            cosmetic_payload_bytes: 0,
            http_log: None,
        };
        MitmSettings {
            snapshot: RwLock::new(Arc::new(snapshot)),
            transforms,
        }
    }

    pub fn snapshot(&self) -> Arc<SettingsSnapshot> {
        self.snapshot
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    fn update(&self, change: impl FnOnce(&mut SettingsSnapshot)) {
        let mut guard = self
            .snapshot
            .write()
            .unwrap_or_else(|error| error.into_inner());
        let mut next = guard.as_ref().clone();
        change(&mut next);
        *guard = Arc::new(next);
    }

    pub fn limits(&self) -> MitmLimits {
        self.snapshot().limits.clone()
    }

    pub fn set_limits(&self, limits: MitmLimits) -> Result<(), String> {
        limits.validate()?;
        self.update(|snapshot| snapshot.limits = limits);
        Ok(())
    }

    /// Applies a partial camelCase JSON limits update (for example
    /// `{"maxSessions":256,"pressure":"high"}`). Invalid input is rejected
    /// without changing the active snapshot.
    pub fn set_limits_json(&self, payload: &str) -> Result<(), String> {
        let mut guard = self
            .snapshot
            .write()
            .unwrap_or_else(|error| error.into_inner());
        let mut next = guard.as_ref().clone();
        next.limits.apply_json(payload)?;
        *guard = Arc::new(next);
        Ok(())
    }

    pub fn set_memory_pressure(&self, pressure: MemoryPressure) {
        self.update(|snapshot| snapshot.limits.pressure = pressure);
    }

    pub fn set_pressure(&self, pressure: MemoryPressure) {
        self.set_memory_pressure(pressure);
    }

    pub fn memory_pressure(&self) -> MemoryPressure {
        self.snapshot().limits.pressure
    }

    pub fn transforms(&self) -> Arc<TransformLimiter> {
        Arc::clone(&self.transforms)
    }

    /// Replaces the ALPN protocols MITM is willing to serve. Supported values
    /// are `h2` and `http/1.1`; an empty payload restores the default.
    pub fn set_alpn_protocols(&self, payload: &str) -> Result<(), String> {
        let trimmed = payload.trim();
        if trimmed.is_empty() {
            self.set_enabled_alpn(&default_alpn())
        } else {
            let protocols: Vec<Vec<u8>> = trimmed
                .split(|c: char| c == ',' || c.is_whitespace())
                .filter(|token| !token.is_empty())
                .map(|token| token.as_bytes().to_vec())
                .collect();
            self.set_enabled_alpn(&protocols)
        }
    }

    pub fn set_enabled_alpn(&self, protocols: &[Vec<u8>]) -> Result<(), String> {
        let mut clean = Vec::new();
        for protocol in protocols {
            if protocol.as_slice() != ALPN_H2 && protocol.as_slice() != ALPN_HTTP1 {
                return Err(format!(
                    "unsupported ALPN protocol {:?}",
                    String::from_utf8_lossy(protocol)
                ));
            }
            if !clean.contains(protocol) {
                clean.push(protocol.clone());
            }
        }
        if clean.is_empty() {
            return Err("at least one ALPN protocol must be enabled".to_string());
        }
        self.update(|snapshot| snapshot.enabled_alpn = Arc::new(clean));
        Ok(())
    }

    pub fn enabled_alpn(&self) -> Arc<Vec<Vec<u8>>> {
        Arc::clone(&self.snapshot().enabled_alpn)
    }

    pub fn alpn_protocols(&self) -> Vec<Vec<u8>> {
        (*self.enabled_alpn()).clone()
    }

    pub fn set_cosmetic_rules(&self, payload: &str) {
        let bytes = payload.len() as u64;
        let compiled = compile_cosmetic(payload);
        self.update(|snapshot| {
            snapshot.cosmetic = Arc::new(compiled);
            snapshot.cosmetic_payload_bytes = bytes;
        });
    }

    pub fn cosmetic_rules_empty(&self) -> bool {
        self.cosmetic().is_empty()
    }

    pub fn cosmetic(&self) -> Arc<RuleSet> {
        Arc::clone(&self.snapshot().cosmetic)
    }

    pub fn cosmetic_payload_bytes(&self) -> u64 {
        self.snapshot().cosmetic_payload_bytes
    }

    pub fn set_scriptlet_rules(&self, payload: &str) -> Result<(), String> {
        let store = ScriptletStore::from_json(payload)?;
        self.update(|snapshot| snapshot.scriptlets = Arc::new(store));
        Ok(())
    }

    pub fn scriptlet_rules_empty(&self) -> bool {
        self.scriptlets().is_empty()
    }

    pub fn scriptlets(&self) -> Arc<ScriptletStore> {
        Arc::clone(&self.snapshot().scriptlets)
    }

    pub fn scriptlet_script(&self, host: &str) -> String {
        self.snapshot().scriptlet_script(host)
    }

    pub fn scriptlet_tag(&self, host: &str) -> Option<String> {
        self.snapshot().scriptlet_tag(host)
    }

    pub fn set_remove_param_rules(&self, payload: &str) -> Result<(), String> {
        let store = RemoveParamStore::from_json(payload)?;
        self.update(|snapshot| snapshot.remove_params = Arc::new(store));
        Ok(())
    }

    pub fn remove_params(&self) -> Arc<RemoveParamStore> {
        Arc::clone(&self.snapshot().remove_params)
    }

    pub fn set_request_rules(&self, payload: &str) -> Result<(), String> {
        if payload.trim().is_empty() {
            self.update(|snapshot| {
                snapshot.requests = Arc::new(Vec::new());
                snapshot.request_index = Arc::new(RuleIndex::default());
            });
            return Ok(());
        }
        #[derive(serde::Deserialize)]
        struct RawRule {
            #[serde(default)]
            pattern: String,
            #[serde(default)]
            kind: String,
        }
        let decoded: Vec<RawRule> = serde_json::from_str(payload)
            .map_err(|error| format!("SetRequestRules: invalid JSON: {error}"))?;
        let pairs: Vec<(String, String)> = decoded
            .into_iter()
            .map(|rule| (rule.kind, rule.pattern))
            .collect();
        let compiled = normalize_all(&pairs);
        let index = RuleIndex::new(&compiled);
        self.update(|snapshot| {
            snapshot.requests = Arc::new(compiled);
            snapshot.request_index = Arc::new(index);
        });
        Ok(())
    }

    pub fn requests(&self) -> Arc<Vec<Rule>> {
        Arc::clone(&self.snapshot().requests)
    }

    pub fn request_decision(
        &self,
        scheme: &str,
        host: &str,
        path: &str,
    ) -> Option<match_rule::Decision> {
        self.snapshot().request_decision(scheme, host, path)
    }

    pub fn set_http_log(&self, sink: Option<Arc<dyn HttpLogSink>>) {
        self.update(|snapshot| snapshot.http_log = sink);
    }

    pub fn http_log(&self) -> Option<Arc<dyn HttpLogSink>> {
        self.snapshot().http_log()
    }

    pub fn log_http(
        &self,
        package: &str,
        authority: &str,
        protocol: &str,
        outcome: &str,
        rule: &str,
    ) {
        let snapshot = self
            .snapshot
            .read()
            .unwrap_or_else(|error| error.into_inner());
        snapshot.log_http(package, authority, protocol, outcome, rule);
    }
}

fn default_alpn() -> Vec<Vec<u8>> {
    DEFAULT_ALPN
        .iter()
        .map(|protocol| protocol.to_vec())
        .collect()
}

fn compile_cosmetic(payload: &str) -> RuleSet {
    if payload.trim().is_empty() {
        return RuleSet::Empty;
    }
    #[derive(serde::Deserialize, Default)]
    #[serde(default, rename_all = "camelCase")]
    struct RawDomain {
        hide: Vec<String>,
        exception: Vec<String>,
    }
    #[derive(serde::Deserialize, Default)]
    #[serde(default, rename_all = "camelCase")]
    struct RawRules {
        global_hide: Vec<String>,
        global_exception: Vec<String>,
        domains: HashMap<String, RawDomain>,
    }
    match serde_json::from_str::<RawRules>(payload) {
        Ok(raw) => {
            let mut domains: HashMap<String, DomainRules> = HashMap::new();
            for (host, rules) in raw.domains {
                let host = normalize_host(&host);
                if host.is_empty() {
                    continue;
                }
                let entry = domains.entry(host).or_default();
                entry.hide.extend(rules.hide);
                entry.exception.extend(rules.exception);
            }
            RuleSet::Loaded(Rules {
                global_hide: raw.global_hide,
                global_exception: raw.global_exception,
                domains,
            })
        }
        Err(_) => RuleSet::Invalid,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_payload_disables_injection() {
        let settings = MitmSettings::new();
        assert!(settings.cosmetic_rules_empty());
        settings.set_cosmetic_rules("   ");
        assert!(settings.cosmetic_rules_empty());
        assert_eq!(settings.cosmetic_payload_bytes(), 3);
    }

    #[test]
    fn a_loaded_payload_renders_the_scoped_stylesheet() {
        let settings = MitmSettings::new();
        settings.set_cosmetic_rules(
            r##"{"globalHide":["#ad"],"globalException":[],
                "domains":{"example.com":{"hide":[".banner"],"exception":[]}}}"##,
        );
        assert!(!settings.cosmetic_rules_empty());
        let css = settings.cosmetic().render("ads.example.com");
        assert!(css.contains("#ad { display: none !important; }"), "{css}");
        assert!(
            css.contains(".banner { display: none !important; }"),
            "{css}"
        );
    }

    #[test]
    fn cosmetic_domain_keys_are_normalized_and_merged() {
        let settings = MitmSettings::new();
        settings.set_cosmetic_rules(
            r##"{"domains":{"Example.COM.":{"hide":[".banner"]},"example.com":{"hide":[".ad"]}}}"##,
        );
        let css = settings.cosmetic().render("ads.example.com");
        assert!(
            css.contains(".banner { display: none !important; }"),
            "{css}"
        );
        assert!(css.contains(".ad { display: none !important; }"), "{css}");
    }

    #[test]
    fn an_undecodable_payload_still_injects() {
        let settings = MitmSettings::new();
        settings.set_cosmetic_rules("{");
        assert!(!settings.cosmetic_rules_empty());
        assert_eq!(
            settings.cosmetic().render("example.com"),
            "/* DITING: invalid cosmetic rules */"
        );
    }

    #[test]
    fn request_rules_keep_only_the_matchable_ones() {
        let settings = MitmSettings::new();
        settings
            .set_request_rules(
                r#"[{"pattern":"https://ads.test/p","kind":"block"},
                    {"pattern":"https://ok.test/","kind":"allow"},
                    {"pattern":"https://nope.test/","kind":"deny"},
                    {"pattern":"nope.test","kind":"block"},
                    {"pattern":"path.test/pixel.js","kind":"block"}]"#,
            )
            .expect("valid payload");
        assert_eq!(settings.requests().len(), 4);
        let decision = settings
            .request_decision("https", "ads.test", "/p?x=1")
            .expect("a decision");
        assert!(decision.matched && decision.blocked);
        let host_path = settings
            .request_decision("http", "path.test", "/pixel.js")
            .expect("a decision");
        assert!(host_path.matched && host_path.blocked);
    }

    #[test]
    fn scriptlet_rules_build_a_tag_and_per_host_script() {
        let settings = MitmSettings::new();
        settings
            .set_scriptlet_rules(
                r#"[{"domains":["ads.test"],"name":"noeval","args":[],"isException":false}]"#,
            )
            .expect("valid payload");
        assert!(settings.scriptlet_tag("ads.test").is_some());
        assert!(settings.scriptlet_tag("safe.test").is_none());
        assert!(settings.scriptlet_script("ads.test").contains("noeval"));
    }

    #[test]
    fn alpn_defaults_to_h2_and_http11_and_is_configurable() {
        let settings = MitmSettings::new();
        assert_eq!(settings.alpn_protocols(), default_alpn());
        settings
            .set_alpn_protocols(" http/1.1 , h2, http/1.1 ")
            .expect("valid protocols");
        assert_eq!(
            settings.alpn_protocols(),
            vec![b"http/1.1".to_vec(), b"h2".to_vec()]
        );
        assert!(settings.set_alpn_protocols("h3").is_err());
        settings.set_alpn_protocols("").expect("reset to default");
        assert_eq!(settings.alpn_protocols(), default_alpn());
    }

    #[test]
    fn a_malformed_request_payload_is_reported() {
        let settings = MitmSettings::new();
        let error = settings.set_request_rules("{").expect_err("invalid");
        assert!(
            error.starts_with("SetRequestRules: invalid JSON: "),
            "{error}"
        );
    }

    #[test]
    fn limits_json_follows_the_settings_snapshot_and_rejects_bad_input() {
        let settings = MitmSettings::new();
        assert_eq!(settings.limits(), MitmLimits::default());
        settings
            .set_limits_json(r#"{"maxSessions":7,"pressure":"elevated"}"#)
            .expect("valid limits");
        let limits = settings.limits();
        assert_eq!(limits.max_sessions, 7);
        assert_eq!(limits.pressure, MemoryPressure::Elevated);
        assert_eq!(limits.tls_handshake_timeout_ms, 15_000);
        let error = settings
            .set_limits_json(r#"{"firstByteTimeoutMs":0}"#)
            .expect_err("zero timeout is invalid");
        assert!(error.contains("firstByteTimeoutMs"), "{error}");
        assert_eq!(settings.limits(), limits, "failed update is atomic");
        settings.set_memory_pressure(MemoryPressure::High);
        assert_eq!(settings.memory_pressure(), MemoryPressure::High);
    }

    #[test]
    fn a_captured_snapshot_does_not_change_when_settings_are_replaced() {
        let settings = MitmSettings::new();
        settings.set_cosmetic_rules(r##"{"globalHide":["#old"],"domains":{}}"##);
        settings
            .set_request_rules(r#"[{"pattern":"https://old.test/","kind":"block"}]"#)
            .expect("valid rules");
        let old = settings.snapshot();

        settings.set_cosmetic_rules(r##"{"globalHide":["#new"],"domains":{}}"##);
        settings
            .set_request_rules(r#"[{"pattern":"https://new.test/","kind":"block"}]"#)
            .expect("valid rules");
        let new = settings.snapshot();

        let old_css = old.cosmetic.render("example.test");
        assert!(old_css.contains("#old"), "{old_css}");
        assert!(!old_css.contains("#new"), "{old_css}");
        let old_decision = old
            .request_decision("https", "old.test", "/")
            .expect("decision");
        assert!(old_decision.blocked);
        let new_decision = new.request_decision("https", "old.test", "/");
        assert!(new_decision.is_none_or(|decision| !decision.blocked));
        let new_decision = new
            .request_decision("https", "new.test", "/")
            .expect("decision");
        assert!(new_decision.blocked);
        assert_ne!(old.cosmetic_payload_bytes, 0);
    }

    #[test]
    fn concurrent_updates_and_reads_never_observe_a_torn_snapshot() {
        use std::sync::Arc;
        let settings = Arc::new(MitmSettings::new());
        let writer = Arc::clone(&settings);
        let handle = std::thread::spawn(move || {
            for round in 0..500 {
                let marker = if round % 2 == 0 { "#aa" } else { "#bb" };
                let payload = format!(r##"{{"globalHide":["{marker}"],"domains":{{}}}}"##);
                writer.set_cosmetic_rules(&payload);
                writer
                    .set_limits_json(&format!(r#"{{"maxSessions":{}}}"#, 10 + round % 3))
                    .expect("valid limits");
            }
        });
        let reader = Arc::clone(&settings);
        let reading = std::thread::spawn(move || {
            for _ in 0..500 {
                let snapshot = reader.snapshot();
                let css = snapshot.cosmetic.render("example.test");
                let bytes = snapshot.cosmetic_payload_bytes;
                if bytes == 0 {
                    assert!(css.contains("no cosmetic rules"), "{css}");
                    continue;
                }
                let marker_payload = if css.contains("#aa") {
                    r##"{"globalHide":["#aa"],"domains":{}}"##.len() as u64
                } else {
                    r##"{"globalHide":["#bb"],"domains":{}}"##.len() as u64
                };
                assert!(css.contains("#aa") || css.contains("#bb"), "{css}");
                assert_eq!(bytes, marker_payload, "cosmetic and byte count stay paired");
                assert!(snapshot.limits.max_sessions >= 10);
            }
        });
        handle.join().expect("writer");
        reading.join().expect("reader");
    }
}
