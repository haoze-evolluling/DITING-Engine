use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use diting_bootstrap_core::BootstrapKernel;
use diting_dns_core::message::{extract, status, validate, TYPE_A, TYPE_AAAA};
use diting_dns_wire::format_ipv4;
use tokio::net::UdpSocket;
use tokio::time::timeout;

use crate::config::BootstrapJson;
use crate::logs::{BootstrapEvent, BootstrapSink};
use crate::protect::ProtectorHandle;

pub const QUERY_TIMEOUT: Duration = Duration::from_secs(3);
pub const BOOTSTRAP_PORT: &str = "53";
const READ_BUFFER: usize = 2048;
const MAX_INVALID_RESPONSES: usize = 8;

#[derive(Debug, Clone, PartialEq)]
pub struct BootstrapIp {
    pub id: String,
    pub name: String,
    pub ip: String,
    pub weight: f64,
}

#[derive(Debug, Clone, Default)]
struct State {
    enabled: bool,
    ips: Vec<BootstrapIp>,
}

pub struct Bootstrap {
    state: RwLock<State>,
    kernel: BootstrapKernel,
    sink: Arc<dyn BootstrapSink>,
    protector: ProtectorHandle,
}

impl Bootstrap {
    pub fn new(sink: Arc<dyn BootstrapSink>) -> Self {
        Self::with_protector(sink, ProtectorHandle::new())
    }

    pub fn with_protector(sink: Arc<dyn BootstrapSink>, protector: ProtectorHandle) -> Self {
        Self {
            state: RwLock::new(State::default()),
            kernel: BootstrapKernel::new(),
            sink,
            protector,
        }
    }

    pub fn protector(&self) -> ProtectorHandle {
        self.protector.clone()
    }

    pub fn update(&self, config: &BootstrapJson) {
        let ips: Vec<BootstrapIp> = config
            .ips
            .iter()
            .map(|entry| BootstrapIp {
                id: entry.id.clone(),
                name: entry.name.clone(),
                ip: entry.ip.clone(),
                weight: entry.weight,
            })
            .collect();
        let active_ids: Vec<String> = ips.iter().map(|entry| entry.id.clone()).collect();
        {
            let mut state = self.write();
            state.enabled = config.enabled;
            state.ips = ips;
        }
        self.kernel.retain_health(&active_ids);
        self.kernel.clear_cache();
    }

    pub fn reset(&self) {
        self.kernel.reset();
    }

    pub fn is_enabled(&self) -> bool {
        let state = self.read();
        state.enabled && !state.ips.is_empty()
    }

    pub async fn resolve_host(&self, host: &str) -> Result<String, String> {
        if host.is_empty() {
            return Err("empty host".to_string());
        }
        if host.parse::<IpAddr>().is_ok() {
            return Ok(host.to_string());
        }

        let (enabled, ips) = {
            let state = self.read();
            (state.enabled, state.ips.clone())
        };
        if !enabled || ips.is_empty() {
            return Ok(host.to_string());
        }

        let normalized = host.trim().to_lowercase();
        if let Some(cached) = self.kernel.cache_get(&normalized, now_ns()) {
            return Ok(cached);
        }

        let plan = self.choose_plan(&ips);
        let Some(primary) = plan.primary else {
            return Ok(host.to_string());
        };
        if ips[primary].ip.is_empty() {
            return Err("no bootstrap IP configured".to_string());
        }

        let mut last_error: Option<String> = None;
        let mut order = Vec::with_capacity(1 + plan.fallbacks.len());
        order.push(primary);
        order.extend(plan.fallbacks.iter().copied());

        for (position, index) in order.iter().enumerate() {
            let entry = &ips[*index];
            let started = Instant::now();
            let fallback_used = position > 0;
            let outcome = query_endpoint(&entry.ip, &normalized, &self.protector).await;
            let mut elapsed_ms = started.elapsed().as_millis() as i64;
            if elapsed_ms < 1 {
                elapsed_ms = 1;
            }
            let success = matches!(&outcome, Ok(ip) if !ip.is_empty());
            self.kernel
                .record_result(&entry.id, success, elapsed_ms, now_ns());

            match outcome {
                Ok(ip) if !ip.is_empty() => {
                    self.kernel.cache_put(&normalized, &ip, now_ns());
                    self.sink.bootstrap(&BootstrapEvent {
                        ip_id: entry.id.clone(),
                        ip_name: entry.name.clone(),
                        ip: entry.ip.clone(),
                        host: normalized.clone(),
                        success: true,
                        elapsed_ms,
                        fallback_used,
                        error_message: if plan.exploration && position == 0 {
                            "exploration".to_string()
                        } else {
                            String::new()
                        },
                    });
                    return Ok(ip);
                }
                outcome => {
                    let message = outcome.err().unwrap_or_default();
                    self.sink.bootstrap(&BootstrapEvent {
                        ip_id: entry.id.clone(),
                        ip_name: entry.name.clone(),
                        ip: entry.ip.clone(),
                        host: normalized.clone(),
                        success: false,
                        elapsed_ms,
                        fallback_used,
                        error_message: message.clone(),
                    });
                    last_error = Some(message);
                }
            }
        }

        Err(match last_error {
            Some(error) => format!("bootstrap resolution failed for {host}: {error}"),
            None => format!("all bootstrap servers failed for {host}"),
        })
    }

    fn choose_plan(&self, ips: &[BootstrapIp]) -> diting_bootstrap_core::Plan {
        if ips.is_empty() {
            return diting_bootstrap_core::Plan::default();
        }
        if ips.len() == 1 {
            return diting_bootstrap_core::Plan {
                primary: Some(0),
                fallbacks: Vec::new(),
                exploration: false,
            };
        }
        let entries: Vec<(String, f64)> = ips
            .iter()
            .map(|entry| (entry.id.clone(), entry.weight))
            .collect();
        self.kernel
            .plan(&entries, now_ns(), roll_f64(), roll_f64(), roll_u64())
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, State> {
        self.state.read().unwrap_or_else(|error| error.into_inner())
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, State> {
        self.state
            .write()
            .unwrap_or_else(|error| error.into_inner())
    }
}

async fn query_endpoint(
    bootstrap_ip: &str,
    host: &str,
    protector: &ProtectorHandle,
) -> Result<String, String> {
    let text = if bootstrap_ip.parse::<IpAddr>().is_ok() {
        diting_upstream_core::endpoint::dial_address(bootstrap_ip, BOOTSTRAP_PORT, bootstrap_ip)
    } else {
        bootstrap_ip.to_string()
    };
    let target: std::net::SocketAddr = match text.parse() {
        Ok(address) => address,
        Err(_) => {
            let joined =
                diting_upstream_core::endpoint::dial_address(bootstrap_ip, BOOTSTRAP_PORT, "");
            joined
                .parse()
                .map_err(|_| format!("dial bootstrap {bootstrap_ip}: invalid address"))?
        }
    };

    let socket = crate::resolver::dial::bind_udp(target, protector)
        .and_then(UdpSocket::from_std)
        .map_err(|error| format!("dial bootstrap {}: {error}", target))?;
    socket
        .connect(target)
        .await
        .map_err(|error| format!("dial bootstrap {}: {error}", target))?;

    match exchange(&socket, host, TYPE_A).await? {
        Some(address) => Ok(address),
        None => match exchange(&socket, host, TYPE_AAAA).await? {
            Some(address) => Ok(address),
            None => Err(format!("no A/AAAA record for {host} from {target}")),
        },
    }
}

async fn exchange(socket: &UdpSocket, host: &str, qtype: u16) -> Result<Option<String>, String> {
    let query = crate::resolver::build_query(host, qtype)?;
    let mut buffer = vec![0u8; READ_BUFFER];
    let exchange_io = async {
        socket
            .send(&query)
            .await
            .map_err(|error| format!("write query to {}: {error}", peer_text(socket)))?;
        let mut invalid = 0usize;
        loop {
            let read = socket
                .recv(&mut buffer)
                .await
                .map_err(|error| format!("read response from {}: {error}", peer_text(socket)))?;
            let response = &buffer[..read];
            let validation = validate(&query, response);
            if validation.status != status::ACCEPTED {
                if validation.status == status::UPSTREAM_RCODE {
                    return Err(format!(
                        "bootstrap {} returned {}",
                        peer_text(socket),
                        crate::resolver::plain::rcode_name(validation.rcode)
                    ));
                }
                invalid += 1;
                if invalid >= MAX_INVALID_RESPONSES {
                    return Err(format!(
                        "bootstrap {} sent only invalid responses (status {})",
                        peer_text(socket),
                        validation.status
                    ));
                }
                continue;
            }
            let Some(extracted) = extract(response) else {
                invalid += 1;
                if invalid >= MAX_INVALID_RESPONSES {
                    return Err("unpack DNS response: invalid message".to_string());
                }
                continue;
            };
            for record in &extracted.addresses {
                match (qtype, record.address.len()) {
                    (TYPE_A, 4) => return Ok(Some(format_ipv4(&record.address))),
                    (TYPE_AAAA, 16) => {
                        return Ok(Some(diting_dns_wire::format_ipv6(&record.address)))
                    }
                    _ => {}
                }
            }
            return Ok(None);
        }
    };
    match timeout(QUERY_TIMEOUT, exchange_io).await {
        Ok(result) => result,
        Err(_) => Err(format!(
            "read response from {}: timed out",
            peer_text(socket)
        )),
    }
}

fn peer_text(socket: &UdpSocket) -> String {
    socket
        .peer_addr()
        .map(|address| address.to_string())
        .unwrap_or_else(|_| "bootstrap".to_string())
}

fn roll_f64() -> f64 {
    (roll_u64() >> 11) as f64 / (1u64 << 53) as f64
}

fn roll_u64() -> u64 {
    static COUNTER: AtomicU64 = AtomicU64::new(0x9e37_79b9_7f4a_7c15);
    let mut state = COUNTER.fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed)
        ^ SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos() as u64)
            .unwrap_or(0);
    state ^= state << 13;
    state ^= state >> 7;
    state ^= state << 17;
    state
}

pub fn now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logs::EventSink;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Recorder {
        events: Mutex<Vec<BootstrapEvent>>,
    }

    impl BootstrapSink for Recorder {
        fn bootstrap(&self, event: &BootstrapEvent) {
            self.events.lock().unwrap().push(event.clone());
        }
    }

    impl EventSink for Recorder {
        fn batch(&self, _payload: &[u8]) {}
        fn race(&self, _event: crate::logs::RaceEvent) {}
        fn bootstrap(&self, event: BootstrapEvent) {
            BootstrapSink::bootstrap(self, &event);
        }
    }

    fn config(enabled: bool, ips: &[(&str, &str)]) -> BootstrapJson {
        BootstrapJson {
            enabled,
            ips: ips
                .iter()
                .map(|(id, ip)| crate::config::BootstrapIpJson {
                    id: id.to_string(),
                    name: id.to_string(),
                    ip: ip.to_string(),
                    weight: 1.0,
                })
                .collect(),
        }
    }

    #[tokio::test]
    async fn a_literal_never_reaches_the_network() {
        let recorder = Arc::new(Recorder::default());
        let bootstrap = Bootstrap::new(recorder.clone());
        bootstrap.update(&config(true, &[("a", "192.0.2.1")]));
        assert_eq!(
            bootstrap.resolve_host("1.1.1.1").await.expect("literal"),
            "1.1.1.1"
        );
        assert!(recorder.events.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_disabled_bootstrap_returns_the_hostname() {
        let bootstrap = Bootstrap::new(Arc::new(Recorder::default()));
        assert!(!bootstrap.is_enabled());
        assert_eq!(
            bootstrap.resolve_host("dns.example").await.expect("host"),
            "dns.example"
        );

        bootstrap.update(&config(false, &[("a", "192.0.2.1")]));
        assert!(!bootstrap.is_enabled());
        assert_eq!(
            bootstrap.resolve_host("dns.example").await.expect("host"),
            "dns.example"
        );
    }

    #[test]
    fn rolls_stay_in_range() {
        for _ in 0..1000 {
            let roll = roll_f64();
            assert!((0.0..1.0).contains(&roll), "{roll}");
        }
    }

    #[test]
    fn the_host_cache_is_cleared_by_a_config_change() {
        let bootstrap = Bootstrap::new(Arc::new(Recorder::default()));
        bootstrap.update(&config(true, &[("a", "192.0.2.1")]));
        bootstrap
            .kernel
            .cache_put("dns.example", "192.0.2.9", now_ns());
        assert_eq!(
            bootstrap
                .kernel
                .cache_get("dns.example", now_ns())
                .as_deref(),
            Some("192.0.2.9")
        );
        bootstrap.update(&config(true, &[("a", "192.0.2.1")]));
        assert!(bootstrap
            .kernel
            .cache_get("dns.example", now_ns())
            .is_none());
    }

    #[test]
    fn a_config_change_prunes_health_for_removed_providers() {
        let bootstrap = Bootstrap::new(Arc::new(Recorder::default()));
        bootstrap.update(&config(true, &[("a", "192.0.2.1"), ("b", "192.0.2.2")]));
        bootstrap.kernel.record_result("a", true, 10, now_ns());
        bootstrap.kernel.record_result("b", true, 10, now_ns());
        assert_eq!(bootstrap.kernel.health_count(), 2);
        bootstrap.update(&config(true, &[("a", "192.0.2.1")]));
        assert_eq!(bootstrap.kernel.health_count(), 1);
        assert!(bootstrap.kernel.score("a", 1.0, now_ns()).sample_count > 0.0);
        assert_eq!(bootstrap.kernel.score("b", 1.0, now_ns()).sample_count, 0.0);
    }

    fn a_reply(query: &[u8], name: &str, address: std::net::Ipv4Addr) -> Vec<u8> {
        use diting_dns_wire::build::{MessageBuilder, RData, ResourceRecord};
        MessageBuilder::reply_to(query)
            .expect("reply")
            .push_answer(ResourceRecord::new(
                name,
                TYPE_A,
                diting_dns_wire::CLASS_IN,
                60,
                RData::A(address),
            ))
            .finish()
            .expect("response")
    }

    fn wrong_question_reply(query: &[u8], name: &str, qtype: u16) -> Vec<u8> {
        use diting_dns_wire::build::{MessageBuilder, RData, ResourceRecord};
        let header = diting_dns_wire::parse_header(query).expect("query header");
        let mut response = MessageBuilder::query(name, qtype, diting_dns_wire::CLASS_IN)
            .set_id(header.id)
            .push_answer(ResourceRecord::new(
                name,
                TYPE_A,
                diting_dns_wire::CLASS_IN,
                60,
                RData::A(std::net::Ipv4Addr::new(192, 0, 2, 99)),
            ))
            .finish()
            .expect("response");
        response[2] |= 0x80;
        response
    }

    #[tokio::test]
    async fn exchange_ignores_responses_with_a_wrong_id_or_question() {
        use diting_dns_wire::build::{MessageBuilder, RData, ResourceRecord};
        let server = UdpSocket::bind("127.0.0.1:0").await.expect("bind server");
        let server_addr = server.local_addr().expect("server address");
        let client = UdpSocket::bind("127.0.0.1:0").await.expect("bind client");
        client.connect(server_addr).await.expect("connect client");
        let responder = tokio::spawn(async move {
            let mut buffer = [0u8; 512];
            let (read, peer) = server.recv_from(&mut buffer).await.expect("receive query");
            let query = &buffer[..read];
            let header = diting_dns_wire::parse_header(query).expect("query header");
            let wrong_id = MessageBuilder::reply_to(query)
                .expect("reply")
                .set_id(header.id.wrapping_add(1))
                .push_answer(ResourceRecord::new(
                    "dns.example",
                    TYPE_A,
                    diting_dns_wire::CLASS_IN,
                    60,
                    RData::A(std::net::Ipv4Addr::new(192, 0, 2, 1)),
                ))
                .finish()
                .expect("wrong id");
            server
                .send_to(&wrong_id, peer)
                .await
                .expect("send wrong id");
            let wrong_name = wrong_question_reply(query, "other.example", TYPE_A);
            server
                .send_to(&wrong_name, peer)
                .await
                .expect("send wrong name");
            let wrong_type = wrong_question_reply(query, "dns.example", TYPE_AAAA);
            server
                .send_to(&wrong_type, peer)
                .await
                .expect("send wrong type");
            let good = a_reply(query, "dns.example", std::net::Ipv4Addr::new(192, 0, 2, 7));
            server.send_to(&good, peer).await.expect("send good");
        });

        let answer = exchange(&client, "dns.example", TYPE_A)
            .await
            .expect("exchange");
        assert_eq!(answer.as_deref(), Some("192.0.2.7"));
        responder.await.expect("responder");
    }

    #[tokio::test]
    async fn exchange_rejects_a_stream_of_invalid_responses() {
        use diting_dns_wire::build::MessageBuilder;
        let server = UdpSocket::bind("127.0.0.1:0").await.expect("bind server");
        let server_addr = server.local_addr().expect("server address");
        let client = UdpSocket::bind("127.0.0.1:0").await.expect("bind client");
        client.connect(server_addr).await.expect("connect client");
        let responder = tokio::spawn(async move {
            let mut buffer = [0u8; 512];
            let (read, peer) = server.recv_from(&mut buffer).await.expect("receive query");
            let query = &buffer[..read];
            let header = diting_dns_wire::parse_header(query).expect("query header");
            let wrong_id = MessageBuilder::reply_to(query)
                .expect("reply")
                .set_id(header.id.wrapping_add(1))
                .finish()
                .expect("wrong id");
            for _ in 0..MAX_INVALID_RESPONSES {
                server
                    .send_to(&wrong_id, peer)
                    .await
                    .expect("send wrong id");
            }
        });

        let error = exchange(&client, "dns.example", TYPE_A)
            .await
            .expect_err("only invalid responses must fail");
        assert!(error.contains("invalid responses"), "{error}");
        responder.await.expect("responder");
    }
}
