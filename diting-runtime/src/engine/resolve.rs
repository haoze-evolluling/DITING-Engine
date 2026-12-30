use diting_dns_core::message::{TYPE_A, TYPE_AAAA};
use diting_dns_core::reply::REWRITE_ANSWER_TTL;
use diting_dns_wire::format_ipv4;

use super::Engine;

impl Engine {
    pub fn resolve_domain_blocking(&self, domain: &str, ipv4: bool) -> String {
        let domain = domain.to_string();
        if tokio::runtime::Handle::try_current().is_ok() {
            return tokio::task::block_in_place(|| {
                self.runtime
                    .handle()
                    .block_on(async { self.resolve_domain(&domain, ipv4).await })
            });
        }
        self.runtime
            .handle()
            .block_on(async { self.resolve_domain(&domain, ipv4).await })
    }

    pub async fn resolve_domain(&self, domain: &str, ipv4: bool) -> String {
        let domain = diting_config_core::rewrite::normalize_domain(domain);
        if let Err(error) = crate::resolver::validate_domain(&domain) {
            return resolve_domain_error_json(&error);
        }
        let qtype = if ipv4 { TYPE_A } else { TYPE_AAAA };

        if let Some(entry) = self.rewrites.lookup(&domain) {
            let ip = if ipv4 { entry.ip4 } else { entry.ip6 };
            if !ip.is_empty() {
                return resolve_domain_json(&[ip], &[REWRITE_ANSWER_TTL as i64], "rewrite", "", "");
            }
        }

        if self.filter_dns() && self.policy().is_active() && self.policy().has_rules() {
            if let Some(verdict) = self.policy().evaluate(&domain, "", qtype) {
                if verdict.blocked {
                    return resolve_domain_json(&[], &[], "blocked", &verdict.reason, "");
                }
            }
        }

        let resolver = self.resolver();
        if resolver.is_empty() {
            return resolve_domain_error_json("tunnel resolver not active");
        }

        let response = match resolver.resolve_name(&domain, qtype).await {
            Ok(response) => response,
            Err(error) => return resolve_domain_error_json(&error),
        };
        let Some(extracted) = diting_dns_core::message::extract(&response) else {
            return resolve_domain_error_json("DNS answer extract failed");
        };
        if extracted.blocked {
            return resolve_domain_json(&[], &[], "blocked", "upstream_dns", "");
        }

        let mut ips = Vec::new();
        let mut ttls = Vec::new();
        for record in &extracted.addresses {
            if (record.rrtype == TYPE_A as u8) != ipv4 || record.address.is_empty() {
                continue;
            }
            ips.push(match record.address.len() {
                4 => format_ipv4(&record.address),
                16 => diting_dns_wire::format_ipv6(&record.address),
                _ => continue,
            });
            ttls.push(record.ttl as i64);
        }
        if let Some(reason) = self.ip_rules_blocked(ips.iter().map(String::as_str)) {
            return resolve_domain_json(&[], &[], "blocked", &reason, "");
        }
        let qnames = [domain.to_string()];
        if let Some(reason) = crate::dns::forward::blocked_response_reason(
            self,
            &qnames,
            &response,
            &extracted.ips,
            qtype,
            "",
        ) {
            return resolve_domain_json(&[], &[], "blocked", &reason, "");
        }
        if ips.is_empty() {
            let reason = rcode_text(extracted.rcode);
            return resolve_domain_json(&[], &[], "nodata", &reason, "");
        }
        resolve_domain_json(&ips, &ttls, "upstream", "", "")
    }
}

fn resolve_domain_json(
    ips: &[String],
    ttls: &[i64],
    source: &str,
    reason: &str,
    error: &str,
) -> String {
    let mut document = serde_json::Map::new();
    if !ips.is_empty() {
        document.insert("ips".to_string(), serde_json::json!(ips));
    }
    if !ttls.is_empty() {
        document.insert("ttls".to_string(), serde_json::json!(ttls));
    }
    document.insert("source".to_string(), serde_json::json!(source));
    if !reason.is_empty() {
        document.insert("reason".to_string(), serde_json::json!(reason));
    }
    if !error.is_empty() {
        document.insert("error".to_string(), serde_json::json!(error));
    }
    serde_json::Value::Object(document).to_string()
}

pub fn resolve_domain_error_json(message: &str) -> String {
    let mut document = serde_json::Map::new();
    document.insert("source".to_string(), serde_json::json!(""));
    document.insert("error".to_string(), serde_json::json!(message));
    serde_json::Value::Object(document).to_string()
}

fn rcode_text(rcode: u16) -> String {
    match rcode {
        0 => "NOERROR".to_string(),
        1 => "FORMERR".to_string(),
        2 => "SERVFAIL".to_string(),
        3 => "NXDOMAIN".to_string(),
        4 => "NOTIMP".to_string(),
        5 => "REFUSED".to_string(),
        _ => "no answer records".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, UdpSocket};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread::JoinHandle;
    use std::time::Duration;

    use diting_dns_wire::build::{MessageBuilder, RData, ResourceRecord};
    use diting_dns_wire::{CLASS_IN, TYPE_A, TYPE_CNAME};

    struct Upstream {
        address: String,
        stop: Arc<AtomicBool>,
        worker: Option<JoinHandle<()>>,
    }

    impl Upstream {
        fn start(answer: impl Fn(&[u8]) -> Vec<u8> + Send + 'static) -> Self {
            let socket = UdpSocket::bind("127.0.0.1:0").expect("bind upstream");
            socket
                .set_read_timeout(Some(Duration::from_millis(50)))
                .expect("read timeout");
            let address = socket.local_addr().expect("upstream address").to_string();
            let stop = Arc::new(AtomicBool::new(false));
            let worker_stop = Arc::clone(&stop);
            let worker = std::thread::spawn(move || {
                let mut buffer = [0u8; 4096];
                while !worker_stop.load(Ordering::Acquire) {
                    let (read, peer) = match socket.recv_from(&mut buffer) {
                        Ok(received) => received,
                        Err(error)
                            if matches!(
                                error.kind(),
                                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                            ) =>
                        {
                            continue;
                        }
                        Err(_) => break,
                    };
                    let response = answer(&buffer[..read]);
                    let _ = socket.send_to(&response, peer);
                }
            });
            Self {
                address,
                stop,
                worker: Some(worker),
            }
        }
    }

    impl Drop for Upstream {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(worker) = self.worker.take() {
                let _ = worker.join();
            }
        }
    }

    fn engine_with_upstream(upstream: &str, rebinding: bool, allow: &[&str]) -> Engine {
        let engine = Engine::new();
        engine.set_filter_dns(true);
        let policy = serde_json::json!({
            "filterEnabled": true,
            "globalAllow": allow,
            "globalBlock": ["tracker.example"],
        });
        let error = engine.apply_rule_snapshot(&policy.to_string());
        assert!(error.is_empty(), "{error}");
        let config = serde_json::json!({
            "mode": "single",
            "providers": [{"id": "local", "protocol": "PLAIN", "server": upstream}],
            "cache": {"enabled": false},
            "bootstrap": {"enabled": false, "ips": []},
            "privacy": {"rebindingProtection": rebinding},
        });
        engine
            .apply_dns_config(&config.to_string())
            .expect("dns config");
        engine
    }

    fn resolve_json(engine: &Engine, domain: &str) -> serde_json::Value {
        let document = engine.block_on(engine.resolve_domain(domain, true));
        serde_json::from_str(&document).expect("resolve json")
    }

    fn chain_answer(query: &[u8]) -> Vec<u8> {
        MessageBuilder::reply_to(query)
            .expect("reply")
            .set_recursion_available(true)
            .push_answer(ResourceRecord::new(
                "allowed.example",
                TYPE_CNAME,
                CLASS_IN,
                60,
                RData::Cname("tracker.example".to_string()),
            ))
            .push_answer(ResourceRecord::new(
                "tracker.example",
                TYPE_A,
                CLASS_IN,
                60,
                RData::A(Ipv4Addr::new(203, 0, 113, 7)),
            ))
            .finish()
            .expect("response")
    }

    #[test]
    fn invalid_domains_return_error_json_before_reaching_a_resolver() {
        let engine = Engine::new();
        for domain in [
            "",
            ".",
            "a..b",
            &"a".repeat(64),
            "bad host",
            "user@example.com",
        ] {
            let document = engine.block_on(engine.resolve_domain(domain, true));
            let parsed: serde_json::Value = serde_json::from_str(&document).expect("error json");
            assert!(parsed.get("ips").is_none(), "{domain:?}: {document}");
            let error = parsed
                .get("error")
                .and_then(|value| value.as_str())
                .unwrap_or_default();
            assert!(
                error.starts_with("invalid domain"),
                "{domain:?}: {document}"
            );
        }
    }

    #[test]
    fn resolve_domain_blocks_a_policy_blocked_chain_target() {
        let upstream = Upstream::start(chain_answer);
        let engine = engine_with_upstream(&upstream.address, false, &[]);
        let document = resolve_json(&engine, "allowed.example");
        assert_eq!(document["source"], serde_json::json!("blocked"));
        assert_eq!(document["reason"], serde_json::json!("tracker.example"));
        assert!(document.get("ips").is_none(), "{document}");
    }

    #[test]
    fn resolve_domain_lets_an_explicitly_allowed_qname_resolve_its_chain() {
        let upstream = Upstream::start(chain_answer);
        let engine = engine_with_upstream(&upstream.address, false, &["allowed.example"]);
        let document = resolve_json(&engine, "allowed.example");
        assert_eq!(document["source"], serde_json::json!("upstream"));
        assert_eq!(document["ips"], serde_json::json!(["203.0.113.7"]));
    }

    #[test]
    fn resolve_domain_blocks_private_answers_when_rebinding_protection_is_on() {
        let upstream = Upstream::start(|query| {
            MessageBuilder::reply_to(query)
                .expect("reply")
                .push_answer(ResourceRecord::new(
                    "private.example",
                    TYPE_A,
                    CLASS_IN,
                    60,
                    RData::A(Ipv4Addr::new(10, 0, 0, 5)),
                ))
                .finish()
                .expect("response")
        });
        let protected = engine_with_upstream(&upstream.address, true, &[]);
        let document = resolve_json(&protected, "private.example");
        assert_eq!(document["source"], serde_json::json!("blocked"));
        assert_eq!(document["reason"], serde_json::json!("rebinding_protected"));
        assert!(document.get("ips").is_none(), "{document}");

        let open = engine_with_upstream(&upstream.address, false, &[]);
        let document = resolve_json(&open, "private.example");
        assert_eq!(document["source"], serde_json::json!("upstream"));
        assert_eq!(document["ips"], serde_json::json!(["10.0.0.5"]));
    }
}
