use std::collections::HashMap;
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener as StdTcpListener,
    UdpSocket as StdUdpSocket,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc as std_mpsc, Arc, Mutex};
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, Semaphore};
use tokio::task::JoinHandle;

use crate::engine::Engine;
use crate::error::{EngineError, EngineResult};

pub const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(15);
pub const UDP_BUFFER: usize = 4096;
pub const MAX_INFLIGHT: usize = 256;
pub const MAX_UDP_INFLIGHT: usize = MAX_INFLIGHT;
pub const MAX_TCP_INFLIGHT: usize = MAX_INFLIGHT;
pub const MAX_TCP_CONNECTIONS_PER_IP: usize = 32;

const ERROR_BACKOFF_INITIAL_MS: u64 = 5;
const ERROR_BACKOFF_MAX_MS: u64 = 500;
const SHUTDOWN_TIMEOUT: Duration = Duration::from_millis(250);

pub struct Standalone {
    port: u16,
    stopped: Arc<AtomicBool>,
    tasks: Vec<JoinHandle<()>>,
    done: Option<std_mpsc::Receiver<()>>,
}

impl Standalone {
    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        self.stopped.store(true, Ordering::Release);
        let tasks = std::mem::take(&mut self.tasks);
        for task in &tasks {
            task.abort();
        }
        if let Some(done) = self.done.take() {
            let _ = done.recv_timeout(SHUTDOWN_TIMEOUT);
        }
    }
}

impl Drop for Standalone {
    fn drop(&mut self) {
        self.shutdown();
    }
}

pub fn start(engine: Arc<Engine>, port: u16) -> EngineResult<Standalone> {
    start_on(
        engine,
        port,
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    )
}

pub fn start_local(engine: Arc<Engine>, port: u16) -> EngineResult<Standalone> {
    start_on(
        engine,
        port,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    )
}

fn start_on(
    engine: Arc<Engine>,
    port: u16,
    ipv4: IpAddr,
    ipv6: IpAddr,
) -> EngineResult<Standalone> {
    let (udp4, tcp4, port) = bind_ipv4_pair(ipv4, port)?;

    let udp6 = bind_udp(ipv6, port, true).ok();
    let tcp6 = bind_tcp(ipv6, port, true).ok();
    if udp6.is_none() || tcp6.is_none() {
        engine.log_error(&format!("Standalone IPv6 not available on port {port}"));
    }

    let stopped = Arc::new(AtomicBool::new(false));
    let udp_permits = Arc::new(Semaphore::new(MAX_UDP_INFLIGHT));
    let tcp_permits = Arc::new(Semaphore::new(MAX_TCP_INFLIGHT));
    let connections = IpConnectionLimiter::new();
    let (done_tx, done_rx) = std_mpsc::channel::<()>();

    let (udp4, tcp4) = to_async(engine.runtime(), udp4, tcp4);
    let udp6 = udp6.map(|socket| to_async_udp(engine.runtime(), socket));
    let tcp6 = tcp6.map(|socket| to_async_tcp(engine.runtime(), socket));

    let mut tasks = Vec::new();
    tasks.push(spawn_udp(
        Arc::clone(&engine),
        udp4,
        udp_permits.clone(),
        stopped.clone(),
        done_tx.clone(),
    ));
    tasks.push(spawn_tcp(
        Arc::clone(&engine),
        tcp4,
        tcp_permits.clone(),
        stopped.clone(),
        Arc::clone(&connections),
        done_tx.clone(),
    ));
    if let Some(udp6) = udp6 {
        tasks.push(spawn_udp(
            Arc::clone(&engine),
            udp6,
            udp_permits.clone(),
            stopped.clone(),
            done_tx.clone(),
        ));
    }
    if let Some(tcp6) = tcp6 {
        tasks.push(spawn_tcp(
            Arc::clone(&engine),
            tcp6,
            tcp_permits.clone(),
            stopped.clone(),
            connections,
            done_tx.clone(),
        ));
    }
    drop(done_tx);

    Ok(Standalone {
        port,
        stopped,
        tasks,
        done: Some(done_rx),
    })
}

fn bind_ipv4_pair(address: IpAddr, port: u16) -> EngineResult<(StdUdpSocket, StdTcpListener, u16)> {
    let attempts = if port == 0 { 8 } else { 1 };
    let mut last_error = String::new();
    for _ in 0..attempts {
        let udp = bind_udp(address, port, false).map_err(|error| {
            EngineError::bind(format!(
                "IPv4 UDP Server failed to bind {address}:{port}: {error}"
            ))
        })?;
        let actual = if port == 0 {
            udp.local_addr()
                .map_err(|error| {
                    EngineError::bind(format!("IPv4 UDP Server failed to bind: {error}"))
                })?
                .port()
        } else {
            port
        };
        match bind_tcp(address, actual, false) {
            Ok(tcp) => return Ok((udp, tcp, actual)),
            Err(error) => {
                last_error = format!("IPv4 TCP Server failed to bind {address}:{actual}: {error}");
                if port != 0 {
                    break;
                }
            }
        }
    }
    Err(EngineError::bind(last_error))
}

fn bind_udp(address: IpAddr, port: u16, v6_only: bool) -> std::io::Result<StdUdpSocket> {
    let socket = new_socket(address, Type::DGRAM, v6_only)?;
    socket.bind(&SocketAddr::new(address, port).into())?;
    Ok(socket.into())
}

fn bind_tcp(address: IpAddr, port: u16, v6_only: bool) -> std::io::Result<StdTcpListener> {
    let socket = new_socket(address, Type::STREAM, v6_only)?;
    socket.bind(&SocketAddr::new(address, port).into())?;
    socket.listen(128)?;
    Ok(socket.into())
}

fn new_socket(address: IpAddr, kind: Type, v6_only: bool) -> std::io::Result<Socket> {
    let domain = if address.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let protocol = if kind == Type::DGRAM {
        Some(Protocol::UDP)
    } else {
        Some(Protocol::TCP)
    };
    let socket = Socket::new(domain, kind, protocol)?;
    if v6_only {
        socket.set_only_v6(true)?;
    }
    socket.set_nonblocking(true)?;
    Ok(socket)
}

fn to_async(
    runtime: &tokio::runtime::Runtime,
    udp: StdUdpSocket,
    tcp: StdTcpListener,
) -> (UdpSocket, TcpListener) {
    let _guard = runtime.enter();
    (
        UdpSocket::from_std(udp).expect("a bound UDP socket is usable"),
        TcpListener::from_std(tcp).expect("a bound TCP listener is usable"),
    )
}

fn to_async_udp(runtime: &tokio::runtime::Runtime, udp: StdUdpSocket) -> UdpSocket {
    let _guard = runtime.enter();
    UdpSocket::from_std(udp).expect("a bound UDP socket is usable")
}

fn to_async_tcp(runtime: &tokio::runtime::Runtime, tcp: StdTcpListener) -> TcpListener {
    let _guard = runtime.enter();
    TcpListener::from_std(tcp).expect("a bound TCP listener is usable")
}

fn rate_addr(peer: SocketAddr) -> Option<diting_ratelimit_core::Addr> {
    match peer.ip() {
        IpAddr::V4(v4) => diting_ratelimit_core::Addr::from_bytes(&v4.octets()),
        IpAddr::V6(v6) => diting_ratelimit_core::Addr::from_bytes(&v6.octets()),
    }
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(address) => match address.to_ipv4_mapped() {
            Some(mapped) => IpAddr::V4(mapped),
            None => IpAddr::V6(address),
        },
        address => address,
    }
}

struct IpConnectionLimiter {
    active: Mutex<HashMap<IpAddr, usize>>,
}

impl IpConnectionLimiter {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            active: Mutex::new(HashMap::new()),
        })
    }

    fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<IpConnectionPermit> {
        let ip = canonical_ip(ip);
        let mut active = self
            .active
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let count = active.entry(ip).or_insert(0);
        if *count >= MAX_TCP_CONNECTIONS_PER_IP {
            return None;
        }
        *count += 1;
        Some(IpConnectionPermit {
            limiter: Arc::clone(self),
            ip,
        })
    }
}

struct IpConnectionPermit {
    limiter: Arc<IpConnectionLimiter>,
    ip: IpAddr,
}

impl Drop for IpConnectionPermit {
    fn drop(&mut self) {
        let mut active = self
            .limiter
            .active
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(count) = active.get_mut(&self.ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                active.remove(&self.ip);
            }
        }
    }
}

fn next_backoff(consecutive: &mut u32) -> Duration {
    let exponent = (*consecutive).min(7);
    *consecutive = consecutive.saturating_add(1);
    let millis = ERROR_BACKOFF_INITIAL_MS.saturating_mul(1u64 << exponent);
    Duration::from_millis(millis.min(ERROR_BACKOFF_MAX_MS))
}

fn log_backoff_error(engine: &Engine, consecutive: u32, context: &str, error: &std::io::Error) {
    if consecutive == 0 || consecutive.is_power_of_two() {
        engine.log_error(&format!("{context}: {error}"));
    }
}

fn spawn_udp(
    engine: Arc<Engine>,
    socket: UdpSocket,
    permits: Arc<Semaphore>,
    stopped: Arc<AtomicBool>,
    done: std_mpsc::Sender<()>,
) -> JoinHandle<()> {
    let receiver = engine.runtime().handle().clone();
    receiver.spawn(async move {
        let _done = done;
        let socket = Arc::new(socket);
        let mut buffer = vec![0u8; UDP_BUFFER];
        let (replies, mut answered) = mpsc::channel::<(Vec<u8>, SocketAddr)>(MAX_INFLIGHT);
        let mut errors = 0u32;
        loop {
            if stopped.load(Ordering::Acquire) {
                return;
            }
            tokio::select! {
                received = socket.recv_from(&mut buffer) => {
                    let (read, peer) = match received {
                        Ok(received) => {
                            errors = 0;
                            received
                        }
                        Err(error) => {
                            if stopped.load(Ordering::Acquire) {
                                return;
                            }
                            log_backoff_error(&engine, errors, "Standalone UDP receive", &error);
                            tokio::time::sleep(next_backoff(&mut errors)).await;
                            continue;
                        }
                    };
                    if !engine.allow_client(rate_addr(peer).as_ref(), crate::resolver::now_ns()) {
                        continue;
                    }
                    let query = buffer[..read].to_vec();
                    let engine = Arc::clone(&engine);
                    let replies = replies.clone();
                    let permit = match permits.clone().try_acquire_owned() {
                        Ok(permit) => permit,
                        Err(_) => continue,
                    };
                    tokio::spawn(async move {
                        let _permit = permit;
                        let client = crate::dns::ClientMeta {
                            ip: peer.ip().to_string(),
                            protocol: "udp".to_string(),
                        };
                        if let Some(response) = crate::dns::serve_for_client(
                            &engine,
                            &query,
                            crate::dns::APP_NAME,
                            &client,
                        )
                        .await
                        {
                            crate::dns::remember_answers(&engine, &query, &response);
                            let response = crate::dns::fit_udp_response(&query, response);
                            let _ = replies.send((response, peer)).await;
                        }
                    });
                }
                reply = answered.recv() => {
                    let Some((response, peer)) = reply else { return };
                    if let Err(error) = socket.send_to(&response, peer).await {
                        if !stopped.load(Ordering::Acquire) {
                            engine.log_error(&format!(
                                "Standalone UDP reply to {peer} failed: {error}"
                            ));
                        }
                    }
                }
            }
        }
    })
}

fn spawn_tcp(
    engine: Arc<Engine>,
    listener: TcpListener,
    permits: Arc<Semaphore>,
    stopped: Arc<AtomicBool>,
    connections: Arc<IpConnectionLimiter>,
    done: std_mpsc::Sender<()>,
) -> JoinHandle<()> {
    let receiver = engine.runtime().handle().clone();
    receiver.spawn(async move {
        let _done = done;
        let mut errors = 0u32;
        loop {
            if stopped.load(Ordering::Acquire) {
                return;
            }
            let (stream, peer) = match listener.accept().await {
                Ok(accepted) => {
                    errors = 0;
                    accepted
                }
                Err(error) => {
                    if stopped.load(Ordering::Acquire) {
                        return;
                    }
                    log_backoff_error(&engine, errors, "Standalone TCP accept", &error);
                    tokio::time::sleep(next_backoff(&mut errors)).await;
                    continue;
                }
            };
            if !engine.allow_client(rate_addr(peer).as_ref(), crate::resolver::now_ns()) {
                continue;
            }
            let Some(ip_permit) = connections.try_acquire(peer.ip()) else {
                continue;
            };
            let Ok(permit) = permits.clone().try_acquire_owned() else {
                continue;
            };
            let engine = Arc::clone(&engine);
            tokio::spawn(async move {
                let _permit = permit;
                let _ip_permit = ip_permit;
                let _ = serve_tcp_connection(engine, stream, peer, crate::dns::APP_NAME).await;
            });
        }
    })
}

async fn serve_tcp_connection(
    engine: Arc<Engine>,
    mut stream: TcpStream,
    peer: SocketAddr,
    app_name: &str,
) -> std::io::Result<()> {
    let client = crate::dns::ClientMeta {
        ip: peer.ip().to_string(),
        protocol: "tcp".to_string(),
    };
    let mut length = [0u8; 2];
    loop {
        match tokio::time::timeout(TCP_IDLE_TIMEOUT, stream.read_exact(&mut length)).await {
            Ok(Ok(_)) => {}
            Ok(Err(_)) | Err(_) => return Ok(()),
        }
        let size = u16::from_be_bytes(length) as usize;
        if size < 12 {
            return Ok(());
        }
        let mut query = vec![0u8; size];
        match tokio::time::timeout(TCP_IDLE_TIMEOUT, stream.read_exact(&mut query)).await {
            Ok(Ok(_)) => {}
            Ok(Err(_)) | Err(_) => return Ok(()),
        }
        if !engine.allow_connection_rate(
            crate::connection_limit::BucketKind::Query,
            crate::attribution::UID_UNKNOWN,
            crate::resolver::now_ns(),
        ) {
            return Ok(());
        }
        let Some(response) = crate::dns::serve_for_client(&engine, &query, app_name, &client).await
        else {
            continue;
        };
        crate::dns::remember_answers(&engine, &query, &response);
        if let Err(error) = write_tcp_response(&mut stream, &response).await {
            if error.kind() == std::io::ErrorKind::InvalidData {
                engine.log_error(&error.to_string());
            }
            return Err(error);
        }
    }
}

async fn write_tcp_response(stream: &mut TcpStream, response: &[u8]) -> std::io::Result<()> {
    let length = u16::try_from(response.len()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "Standalone TCP response of {} bytes exceeds the 65535-byte limit",
                response.len()
            ),
        )
    })?;
    stream.write_all(&length.to_be_bytes()).await?;
    stream.write_all(response).await?;
    stream.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection_limit::Config as ConnectionLimitConfig;

    async fn connected_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("listener address");
        let connecting =
            tokio::spawn(async move { TcpStream::connect(address).await.expect("connect") });
        let (server, _) = listener.accept().await.expect("accept");
        let client = connecting.await.expect("connect task");
        (server, client)
    }

    fn framed(query: &[u8]) -> Vec<u8> {
        let mut out = (query.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(query);
        out
    }

    #[tokio::test]
    async fn a_truncated_tcp_query_body_is_not_served() {
        let engine = Arc::new(Engine::new());
        let (server, mut client) = connected_pair().await;
        let query = crate::resolver::build_query("example.test", 1).expect("query");
        let mut partial = (query.len() as u16).to_be_bytes().to_vec();
        partial.extend_from_slice(&query[..query.len() - 1]);
        client
            .write_all(&partial)
            .await
            .expect("write partial frame");
        client.shutdown().await.expect("close write half");
        let peer = client.local_addr().expect("client address");
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            serve_tcp_connection(Arc::clone(&engine), server, peer, "test"),
        )
        .await
        .expect("server returns on EOF");
        assert!(result.is_ok());
        assert_eq!(
            engine.total_queries(),
            0,
            "a partial query must not be padded with zeroes and served"
        );
    }

    #[tokio::test]
    async fn an_oversized_tcp_response_is_rejected_instead_of_truncated() {
        let (mut server, mut client) = connected_pair().await;
        let oversized = vec![0u8; usize::from(u16::MAX) + 1];
        let error = write_tcp_response(&mut server, &oversized)
            .await
            .expect_err("oversized response is rejected");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        drop(server);
        let mut byte = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(1), client.read(&mut byte))
            .await
            .expect("read resolves")
            .expect("read result");
        assert_eq!(read, 0, "no truncated frame is written");
    }

    #[tokio::test]
    async fn a_tcp_connection_is_cut_off_after_the_query_budget() {
        let engine = Arc::new(Engine::new());
        engine.set_rewrite_rules(r#"{"example.test":"1.2.3.4"}"#);
        engine.set_connection_rate_limit(ConnectionLimitConfig {
            enabled: true,
            rate: 5,
            burst: 10,
        });
        let (server, mut client) = connected_pair().await;
        let peer = client.local_addr().expect("client address");
        let task = tokio::spawn(serve_tcp_connection(
            Arc::clone(&engine),
            server,
            peer,
            "test",
        ));
        for index in 0..10u16 {
            let query = crate::resolver::build_query("example.test", 1).expect("query");
            client
                .write_all(&framed(&query))
                .await
                .expect("write query");
            let mut length = [0u8; 2];
            client.read_exact(&mut length).await.expect("read length");
            let mut response = vec![0u8; u16::from_be_bytes(length) as usize];
            client
                .read_exact(&mut response)
                .await
                .expect("read response");
            assert_eq!(&response[..2], &query[..2], "query {index}");
        }
        let query = crate::resolver::build_query("example.test", 1).expect("query");
        client
            .write_all(&framed(&query))
            .await
            .expect("write over-budget query");
        let mut byte = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(2), client.read(&mut byte))
            .await
            .expect("connection closes promptly")
            .expect("read result");
        assert_eq!(read, 0, "the over-budget query is not answered");
        let result = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("server task exits")
            .expect("join");
        assert!(result.is_ok());
    }

    #[test]
    fn per_ip_connection_limit_releases_slots() {
        let limiter = IpConnectionLimiter::new();
        let ip: IpAddr = "10.0.0.1".parse().expect("ip");
        let permits: Vec<_> = (0..MAX_TCP_CONNECTIONS_PER_IP)
            .map(|_| limiter.try_acquire(ip).expect("within limit"))
            .collect();
        assert!(limiter.try_acquire(ip).is_none());
        assert!(limiter
            .try_acquire("10.0.0.2".parse().expect("other ip"))
            .is_some());
        drop(permits);
        assert!(limiter.try_acquire(ip).is_some());
    }

    #[test]
    fn ipv4_mapped_ipv6_connections_share_the_ipv4_limit() {
        let limiter = IpConnectionLimiter::new();
        let ipv4: IpAddr = "10.0.0.1".parse().expect("ipv4");
        let mapped: IpAddr = "::ffff:10.0.0.1".parse().expect("mapped");
        let _permits: Vec<_> = (0..MAX_TCP_CONNECTIONS_PER_IP)
            .map(|_| limiter.try_acquire(ipv4).expect("within limit"))
            .collect();
        assert!(limiter.try_acquire(mapped).is_none());
    }

    #[test]
    fn error_backoff_grows_and_caps() {
        let mut errors = 0;
        assert_eq!(next_backoff(&mut errors), Duration::from_millis(5));
        assert_eq!(next_backoff(&mut errors), Duration::from_millis(10));
        assert_eq!(next_backoff(&mut errors), Duration::from_millis(20));
        for _ in 0..20 {
            next_backoff(&mut errors);
        }
        assert_eq!(next_backoff(&mut errors), Duration::from_millis(500));
    }
}
