pub mod handshake;
pub mod udp;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use diting_gate_core::route as scope;
use diting_proxy_core::config::{self, NormalizedConfig, ProxyConfig as KernelConfig};
use tokio::net::TcpStream;

use crate::protect::ProtectorHandle;
use crate::resolver::dial;

pub const DIAL_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Route {
    Direct,
    Proxy,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Target {
    Ip(SocketAddr),
    Domain { host: String, port: u16 },
}

impl Target {
    pub fn domain(host: &str, port: u16) -> Option<Self> {
        let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() || host.len() > 253 || port == 0 {
            return None;
        }
        if host.parse::<std::net::IpAddr>().is_ok() {
            return None;
        }
        let valid = host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        });
        valid.then_some(Self::Domain { host, port })
    }

    pub fn address_text(&self) -> String {
        match self {
            Self::Ip(address) => address.to_string(),
            Self::Domain { host, port } => format!("{host}:{port}"),
        }
    }
}

impl From<SocketAddr> for Target {
    fn from(address: SocketAddr) -> Self {
        Self::Ip(address)
    }
}

impl std::fmt::Display for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.address_text())
    }
}

#[derive(Clone, Debug, Default)]
pub struct Config {
    enabled: bool,
    protocol: String,
    host: String,
    port: i64,
    username: String,
    password: String,
    scope: String,
    uids: Vec<i64>,
}

#[derive(Debug, Default, serde::Deserialize)]
#[serde(default)]
struct RawConfig {
    enabled: bool,
    protocol: String,
    host: String,
    port: i64,
    username: String,
    password: String,
    scope: String,
    uids: Vec<i64>,
}

impl Config {
    pub fn parse(raw: &str) -> Result<Self, String> {
        if raw.trim().is_empty() {
            return Ok(Self::default());
        }
        let decoded: RawConfig = serde_json::from_str(raw)
            .map_err(|error| format!("invalid outbound proxy config: {error}"))?;
        let NormalizedConfig {
            enabled,
            protocol,
            host,
            port,
            scope,
            uids,
            ..
        } = config::normalize(KernelConfig {
            enabled: decoded.enabled,
            protocol: decoded.protocol,
            host: decoded.host,
            port: decoded.port,
            username: decoded.username.clone(),
            password: decoded.password.clone(),
            scope: decoded.scope,
            uids: decoded.uids,
        })?;
        Ok(Self {
            enabled,
            protocol,
            host,
            port,
            username: decoded.username,
            password: decoded.password,
            scope,
            uids,
        })
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    pub fn resolver_uses_proxy(&self) -> bool {
        self.enabled && !self.per_app()
    }

    pub fn per_app(&self) -> bool {
        scope::per_app(self.enabled, &self.scope)
    }

    pub fn route_for(&self, uid: i32) -> Route {
        if !self.enabled {
            return Route::Direct;
        }
        if scope::proxies_uid(self.enabled, &self.scope, i64::from(uid), &self.uids) {
            Route::Proxy
        } else {
            Route::Direct
        }
    }

    pub fn proxy_address(&self) -> String {
        diting_go_compat::netaddr::join_host_port_text(&self.host, &self.port.to_string())
    }

    pub fn supports_udp(&self) -> bool {
        !self.enabled || self.protocol == "socks5"
    }

    pub fn protocol(&self) -> &str {
        &self.protocol
    }

    pub fn uids(&self) -> &[i64] {
        &self.uids
    }
}

pub trait StatusSink: Send + Sync + 'static {
    fn status(&self, state: &str, message: &str);
}

#[derive(Default)]
struct StatusState {
    sink: Option<Arc<dyn StatusSink>>,
    last: Option<(String, String)>,
}

#[derive(Default)]
pub struct StatusDispatcher {
    state: Mutex<StatusState>,
}

impl StatusDispatcher {
    pub fn set(&self, sink: Option<Arc<dyn StatusSink>>) {
        let replay = {
            let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            state.sink = sink;
            match (&state.sink, &state.last) {
                (Some(sink), Some((last_state, last_message))) => {
                    Some((Arc::clone(sink), last_state.clone(), last_message.clone()))
                }
                _ => None,
            }
        };
        if let Some((sink, state, message)) = replay {
            sink.status(&state, &message);
        }
    }

    pub fn report(&self, state: &str, message: &str) {
        let sink = {
            let mut current = self.state.lock().unwrap_or_else(|error| error.into_inner());
            if current
                .last
                .as_ref()
                .is_some_and(|(last_state, last_message)| {
                    last_state == state && last_message == message
                })
            {
                return;
            }
            current.last = Some((state.to_string(), message.to_string()));
            current.sink.clone()
        };
        if let Some(sink) = sink {
            sink.status(state, message);
        }
    }
}

#[derive(Clone)]
pub struct Outbound {
    inner: Arc<Inner>,
}

struct Inner {
    config: Config,
    protector: ProtectorHandle,
    status: Arc<StatusDispatcher>,
}

impl Outbound {
    pub fn direct(protector: ProtectorHandle) -> Self {
        Self::new(
            Config::default(),
            protector,
            Arc::new(StatusDispatcher::default()),
        )
    }

    pub fn new(config: Config, protector: ProtectorHandle, status: Arc<StatusDispatcher>) -> Self {
        Self {
            inner: Arc::new(Inner {
                config,
                protector,
                status,
            }),
        }
    }

    pub fn config(&self) -> &Config {
        &self.inner.config
    }

    pub fn route_for(&self, uid: i32) -> Route {
        self.inner.config.route_for(uid)
    }

    pub fn supports_udp(&self) -> bool {
        self.inner.config.supports_udp()
    }

    pub fn report(&self, state: &str, message: &str) {
        self.inner.status.report(state, message);
    }

    pub async fn dial_tcp(
        &self,
        route: Route,
        target: impl Into<Target>,
    ) -> Result<TcpStream, String> {
        let target = target.into();
        if route == Route::Direct || !self.inner.config.enabled {
            let Target::Ip(address) = target else {
                return Err(format!("direct dial requires an IP address: {target}"));
            };
            return dial::connect_protected(address, &self.inner.protector, DIAL_TIMEOUT)
                .await
                .map_err(|error| format!("dial {target}: {error}"));
        }

        let proxy: SocketAddr = self.inner.config.proxy_address().parse().map_err(|_| {
            format!(
                "invalid proxy address {}",
                self.inner.config.proxy_address()
            )
        })?;
        let mut stream = dial::connect_protected(proxy, &self.inner.protector, DIAL_TIMEOUT)
            .await
            .map_err(|error| {
                let message = format!("connect outbound proxy: {error}");
                self.report("error", &message);
                message
            })?;
        let text = target.address_text();
        let result = match self.inner.config.protocol() {
            "socks5" => tokio::time::timeout(
                DIAL_TIMEOUT,
                handshake::socks5_connect(
                    &mut stream,
                    &self.inner.config.username,
                    &self.inner.config.password,
                    &text,
                ),
            )
            .await
            .unwrap_or_else(|_| Err("SOCKS5 connect: timed out".to_string())),
            _ => tokio::time::timeout(
                DIAL_TIMEOUT,
                handshake::http_connect(
                    &mut stream,
                    &self.inner.config.username,
                    &self.inner.config.password,
                    &text,
                ),
            )
            .await
            .unwrap_or_else(|_| Err("HTTP CONNECT response: timed out".to_string())),
        };
        match result {
            Ok(()) => {
                self.report("ready", "");
                Ok(stream)
            }
            Err(message) => {
                self.report("error", &message);
                Err(message)
            }
        }
    }

    pub async fn dial_udp(
        &self,
        route: Route,
        target: impl Into<Target>,
    ) -> Result<udp::UdpTransport, String> {
        let target = target.into();
        if route == Route::Direct || !self.inner.config.enabled {
            let Target::Ip(address) = target else {
                return Err(format!("direct dial requires an IP address: {target}"));
            };
            return udp::UdpTransport::direct(address, &self.inner.protector).await;
        }
        if !self.inner.config.supports_udp() {
            return Err("outbound proxy does not support UDP".to_string());
        }
        let transport = udp::UdpTransport::socks5(
            target,
            self.inner.config.proxy_address(),
            self.inner.config.username.clone(),
            self.inner.config.password.clone(),
            &self.inner.protector,
        )
        .await;
        match &transport {
            Ok(_) => self.report("ready", ""),
            Err(message) => self.report("error", message),
        }
        transport
    }
}

impl std::fmt::Debug for Outbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Outbound")
            .field("enabled", &self.inner.config.enabled)
            .field("scope", &self.inner.config.scope)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_blank_config_is_disabled() {
        let config = Config::parse("  ").expect("blank");
        assert!(!config.enabled());
        assert_eq!(config.route_for(10086), Route::Direct);
        assert!(config.supports_udp());
    }

    #[test]
    fn the_resolver_follows_the_proxy_only_for_the_all_scope() {
        let all = Config::parse(
            r#"{"enabled":true,"protocol":"socks5","host":"127.0.0.1","port":1080,"scope":"all"}"#,
        )
        .expect("all");
        assert!(all.resolver_uses_proxy());
        let apps = Config::parse(
            r#"{"enabled":true,"protocol":"socks5","host":"127.0.0.1","port":1080,"scope":"apps","uids":[1]}"#,
        )
        .expect("apps");
        assert!(!apps.resolver_uses_proxy(), "per-app keeps DNS direct");
        assert!(!Config::default().resolver_uses_proxy());
    }

    #[test]
    fn the_kernel_owns_the_validation_texts() {
        let error =
            Config::parse(r#"{"enabled":true,"protocol":"ftp","host":"127.0.0.1","port":1080}"#)
                .expect_err("bad protocol");
        assert_eq!(error, "unsupported outbound proxy protocol \"ftp\"");
        let error =
            Config::parse(r#"{"enabled":true,"protocol":"socks5","host":"8.8.8.8","port":1080}"#)
                .expect_err("non-loopback");
        assert!(error.contains("host must be 127.0.0.1 or ::1"), "{error}");
        let error = Config::parse("{\"enabled\":").expect_err("json");
        assert!(
            error.starts_with("invalid outbound proxy config: "),
            "{error}"
        );
    }

    #[test]
    fn the_scope_decides_per_uid() {
        let all = Config::parse(
            r#"{"enabled":true,"protocol":"socks5","host":"127.0.0.1","port":1080,"scope":"all"}"#,
        )
        .expect("all");
        assert_eq!(all.route_for(1000), Route::Proxy);
        assert_eq!(all.route_for(-1), Route::Proxy);

        let apps = Config::parse(
            r#"{"enabled":true,"protocol":"socks5","host":"127.0.0.1","port":1080,"scope":"apps","uids":[1000,1000,0,-5]}"#,
        )
        .expect("apps");
        assert_eq!(apps.uids(), &[1000]);
        assert_eq!(apps.route_for(1000), Route::Proxy);
        assert_eq!(apps.route_for(2000), Route::Direct);
        assert_eq!(
            apps.route_for(-1),
            Route::Direct,
            "an unknown owner stays direct"
        );
    }

    #[test]
    fn http_has_no_datagram_mode() {
        let config =
            Config::parse(r#"{"enabled":true,"protocol":"http","host":"127.0.0.1","port":8080}"#)
                .expect("http");
        assert!(!config.supports_udp());
    }

    #[test]
    fn an_ipv6_proxy_host_is_bracketed_for_the_dial() {
        let config =
            Config::parse(r#"{"enabled":true,"protocol":"socks5","host":"::1","port":1080}"#)
                .expect("v6 loopback");
        assert_eq!(config.proxy_address(), "[::1]:1080");
        let v4 =
            Config::parse(r#"{"enabled":true,"protocol":"socks5","host":"127.0.0.1","port":1080}"#)
                .expect("v4 loopback");
        assert_eq!(v4.proxy_address(), "127.0.0.1:1080");
    }

    #[test]
    fn a_domain_target_is_normalized_and_rejects_ip_literals() {
        let target = Target::domain("Example.COM.", 443).expect("domain");
        assert_eq!(target.address_text(), "example.com:443");
        assert_eq!(target.to_string(), "example.com:443");
        assert_eq!(Target::domain("1.2.3.4", 443), None);
        assert_eq!(Target::domain("", 443), None);
        assert_eq!(Target::domain("bad host", 443), None);
        assert_eq!(Target::domain("a..b", 443), None);
    }

    #[tokio::test]
    async fn a_direct_domain_dial_is_refused() {
        let outbound = Outbound::direct(ProtectorHandle::new());
        let target = Target::domain("example.com", 443).expect("domain");
        let error = outbound
            .dial_tcp(Route::Direct, target)
            .await
            .expect_err("refused");
        assert!(
            error.contains("direct dial requires an IP address"),
            "{error}"
        );
    }

    #[test]
    fn status_events_are_deduplicated() {
        struct Recorder(Mutex<Vec<(String, String)>>);
        impl StatusSink for Recorder {
            fn status(&self, state: &str, message: &str) {
                self.0
                    .lock()
                    .expect("recorder")
                    .push((state.to_string(), message.to_string()));
            }
        }
        let dispatcher = StatusDispatcher::default();
        let recorder = Arc::new(Recorder(Mutex::new(Vec::new())));
        dispatcher.set(Some(recorder.clone()));
        dispatcher.report("connecting", "");
        dispatcher.report("connecting", "");
        dispatcher.report("error", "boom");
        assert_eq!(recorder.0.lock().expect("recorder").len(), 2);
    }

    #[test]
    fn a_new_sink_receives_the_last_status() {
        struct Recorder(Mutex<Vec<(String, String)>>);
        impl StatusSink for Recorder {
            fn status(&self, state: &str, message: &str) {
                self.0
                    .lock()
                    .expect("recorder")
                    .push((state.to_string(), message.to_string()));
            }
        }
        let dispatcher = StatusDispatcher::default();
        dispatcher.report("connecting", "");
        dispatcher.report("connecting", "");
        let first = Arc::new(Recorder(Mutex::new(Vec::new())));
        dispatcher.set(Some(first.clone()));
        assert_eq!(
            *first.0.lock().expect("recorder"),
            vec![("connecting".to_string(), String::new())]
        );

        dispatcher.report("ready", "");
        dispatcher.set(None);
        dispatcher.report("error", "boom");
        let second = Arc::new(Recorder(Mutex::new(Vec::new())));
        dispatcher.set(Some(second.clone()));
        assert_eq!(
            *second.0.lock().expect("recorder"),
            vec![("error".to_string(), "boom".to_string())]
        );
        assert_eq!(
            first.0.lock().expect("recorder").len(),
            2,
            "the previous sink keeps its events"
        );
    }
}
