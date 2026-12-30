use std::sync::atomic::Ordering;
use std::sync::Arc;

use crate::config::DnsConfig;
use crate::error::{EngineError, EngineResult};
use crate::policy::rewrites_from_json;
use crate::resolver::{Resolver, ResolverDeps};

use super::{now_ms, Engine};

impl Engine {
    pub fn apply_dns_config(&self, payload: &str) -> EngineResult<()> {
        let config = DnsConfig::from_json(payload)?;
        let dns64 = Self::build_dns64(config.dns64, &[]).map_err(EngineError::config_invalid)?;

        self.cache.apply_policy(config.cache.clone());
        self.cache.set_capacity(config.cache_max_entries);
        self.publish_resolver(&config);
        self.block_response
            .store(config.block_response, Ordering::Release);
        *self
            .blocked_qtypes
            .write()
            .unwrap_or_else(|error| error.into_inner()) = config.privacy.blocked_qtypes.clone();
        self.rebinding_protection
            .store(config.privacy.rebinding_protection, Ordering::Release);
        *self
            .dns64
            .write()
            .unwrap_or_else(|error| error.into_inner()) = dns64;
        self.set_rate_limit(&config.rate_limit);
        self.set_connection_rate_limit(config.connection_rate_limit);
        *self
            .dynamic_config
            .write()
            .unwrap_or_else(|error| error.into_inner()) = config.dynamic_response;
        self.dynamic_blocks.reset();
        *self
            .config
            .write()
            .unwrap_or_else(|error| error.into_inner()) = Some(config);
        Ok(())
    }

    pub(super) fn publish_resolver(&self, config: &DnsConfig) {
        let deps = ResolverDeps {
            trust: self.upstream_trust(),
            bootstrap: Arc::clone(&self.bootstrap),
            stats: Arc::clone(&self.stats),
            protector: self.protector.clone(),
            outbound: Some(Arc::clone(&self.outbound)),
            system_dns: self.system_dns.clone(),
        };
        let resolver = Arc::new(Resolver::configured(config, deps));
        for reason in resolver.skipped() {
            self.log_error(reason);
        }
        let previous = std::mem::replace(
            &mut *self
                .resolver
                .write()
                .unwrap_or_else(|error| error.into_inner()),
            resolver,
        );
        previous.shutdown();
    }

    pub fn apply_rule_snapshot(&self, payload: &str) -> String {
        self.policy.apply(payload)
    }

    pub fn set_rewrite_rules(&self, payload: &str) {
        if payload.trim().is_empty() {
            self.rewrites
                .publish(diting_dns_core::RewriteTable::build(&[]));
            return;
        }
        match rewrites_from_json(payload) {
            Ok(entries) => self
                .rewrites
                .publish(diting_dns_core::RewriteTable::build(&entries)),
            Err(error) => self.log_error(&error),
        }
    }

    /// Controls DNS-layer policy blocking (domain rules, IP rules and CNAME
    /// chains). Connection-layer SNI/Host blocking is independent: it follows
    /// the policy snapshot's `filterEnabled` flag plus pause and allowlist-only
    /// state.
    pub fn set_filter_dns(&self, enabled: bool) {
        self.filter_dns.store(enabled, Ordering::Release);
    }

    /// Whether DNS-layer policy blocking is enabled; see [`Self::set_filter_dns`].
    pub fn filter_dns(&self) -> bool {
        self.filter_dns.load(Ordering::Acquire)
    }

    pub fn set_block_ipv6(&self, enabled: bool) {
        self.block_ipv6.store(enabled, Ordering::Release);
    }

    pub fn block_ipv6(&self) -> bool {
        self.block_ipv6.load(Ordering::Acquire)
    }

    pub fn set_prefer_ipv6(&self, enabled: bool) {
        self.prefer_ipv6.store(enabled, Ordering::Release);
    }

    pub fn prefer_ipv6(&self) -> bool {
        self.prefer_ipv6.load(Ordering::Acquire)
    }

    pub fn set_system_dns(&self, raw: &str) {
        self.system_dns.set(raw);
        self.system_dns.clear_degraded();
    }

    pub fn reset_resolver_health(&self) {
        self.negative.clear();
        let config = self
            .config
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        if let Some(config) = config {
            self.publish_resolver(&config);
        }
        self.resolver().reset_health();
        self.system_dns.mark_degraded(crate::resolver::now_ns());
    }

    pub fn negative_cache(&self) -> &crate::dns::negative::NegativeCache {
        &self.negative
    }

    pub fn records_blocked(&self, qtype: u16) -> bool {
        self.blocked_qtypes
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .contains(&qtype)
    }

    pub fn rebinding_protection(&self) -> bool {
        self.rebinding_protection.load(Ordering::Acquire)
    }

    fn build_dns64(
        enabled: bool,
        prefixes: &[String],
    ) -> Result<Option<Arc<diting_dns64_core::Engine>>, String> {
        if !enabled {
            return Ok(None);
        }
        diting_dns64_core::Engine::new(true, prefixes)
            .map(|engine| Some(Arc::new(engine)))
            .map_err(|error| format!("dns64 prefix rejected: {error:?}"))
    }

    pub fn set_dns64(&self, enabled: bool, prefixes: &[String]) -> Result<(), String> {
        let engine = Self::build_dns64(enabled, prefixes)?;
        *self
            .dns64
            .write()
            .unwrap_or_else(|error| error.into_inner()) = engine;
        Ok(())
    }

    pub fn dns64(&self) -> Option<Arc<diting_dns64_core::Engine>> {
        self.dns64
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    pub fn set_block_pause_until(&self, until_ms: i64) {
        self.pause_until_ms.store(until_ms, Ordering::Release);
    }

    pub fn block_paused(&self) -> bool {
        let until = self.pause_until_ms.load(Ordering::Acquire);
        until > 0 && now_ms() < until
    }

    pub fn block_pause_until(&self) -> i64 {
        self.pause_until_ms.load(Ordering::Acquire)
    }

    pub fn set_allowlist_only(&self, enabled: bool) {
        self.allowlist_only.store(enabled, Ordering::Release);
    }

    pub fn allowlist_only(&self) -> bool {
        self.allowlist_only.load(Ordering::Acquire)
    }

    pub fn set_block_response_type(&self, response_type: &str) {
        let parsed = diting_config_core::protocol::parse_response_type(response_type).code() as u32;
        self.block_response.store(parsed, Ordering::Release);
    }

    pub fn clear_dns_cache(&self) {
        self.cache.clear();
    }

    pub fn effective_block_response(&self, domain: &str) -> u32 {
        let fallback = self.block_response.load(Ordering::Acquire);
        let config = *self
            .dynamic_config
            .read()
            .unwrap_or_else(|error| error.into_inner());
        if !config.enabled {
            return fallback;
        }
        let clean = diting_config_core::rewrite::normalize_domain(domain);
        if clean.is_empty() {
            return fallback;
        }
        self.dynamic_blocks
            .response_for(&clean, &config, fallback, crate::resolver::now_ns())
    }

    pub fn cache_config(&self) -> diting_dns_cache_core::policy::Config {
        self.cache.policy()
    }

    pub fn dns_config(&self) -> Option<DnsConfig> {
        self.config
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_rewrite_payload_clears_existing_rules() {
        let engine = Engine::new();
        engine.set_rewrite_rules(r#"{"example.test":"1.2.3.4"}"#);
        assert!(engine.rewrites().lookup("example.test").is_some());

        engine.set_rewrite_rules("");
        assert!(engine.rewrites().is_empty());
        assert!(engine.rewrites().lookup("example.test").is_none());

        engine.set_rewrite_rules(r#"{"example.test":"1.2.3.4"}"#);
        engine.set_rewrite_rules("  ");
        assert!(engine.rewrites().is_empty());
    }

    #[test]
    fn an_invalid_rewrite_payload_keeps_existing_rules() {
        let engine = Engine::new();
        engine.set_rewrite_rules(r#"{"example.test":"1.2.3.4"}"#);
        engine.set_rewrite_rules("{");
        let entry = engine.rewrites().lookup("example.test").expect("kept");
        assert_eq!(entry.ip4, "1.2.3.4");
    }

    #[test]
    fn an_invalid_dns_config_payload_keeps_the_previous_configuration() {
        let engine = Engine::new();
        let payload = r#"{"mode":"single","providers":[{"id":"p1","protocol":"PLAIN","server":"8.8.8.8:53","url":"","weight":1}],"blockResponse":"NXDOMAIN","privacy":{"blockRecordTypes":["HTTPS","SVCB"]}}"#;
        engine.apply_dns_config(payload).expect("config");
        let before = engine.dns_config().expect("stored config");
        assert!(engine.apply_dns_config("{").is_err());
        let after = engine.dns_config().expect("stored config");
        assert_eq!(after.providers, before.providers);
        assert_eq!(after.block_response, before.block_response);
        assert_eq!(after.privacy, before.privacy);
    }

    #[test]
    fn a_rejected_dns64_prefix_keeps_the_previous_state() {
        let engine = Engine::new();
        engine.set_dns64(true, &[]).expect("enable dns64");
        assert!(engine.dns64().is_some());
        assert!(engine
            .set_dns64(true, &["not-a-prefix".to_string()])
            .is_err());
        assert!(engine.dns64().is_some());
        engine.set_dns64(false, &[]).expect("disable dns64");
        assert!(engine.dns64().is_none());
        assert!(engine
            .set_dns64(true, &["not-a-prefix".to_string()])
            .is_err());
        assert!(engine.dns64().is_none());
    }
}
