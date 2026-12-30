use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, AcquireError, OwnedSemaphorePermit, Semaphore, TryAcquireError};

use crate::engine::Engine;
use crate::tunnel::dnsflow::Inbound;
use crate::tunnel::queue::{Event, Events, FlowKey};
use crate::tunnel::writeback::MAX_PENDING_WRITE;

pub const PEEK_SIZE: usize = diting_sniffer_core::tls::MAX_CLIENT_HELLO_SIZE;
pub const FIRST_BYTE_TIMEOUT: Duration = Duration::from_secs(5);
pub const PEEK_TIMEOUT: Duration = Duration::from_secs(10);

type CreditAcquire =
    Pin<Box<dyn Future<Output = Result<OwnedSemaphorePermit, AcquireError>> + Send>>;

pub struct ClientStream {
    flow: FlowKey,
    events: Arc<Events>,
    terminal: Arc<AtomicBool>,
    rx: mpsc::Receiver<Inbound>,
    engine: Arc<Engine>,
    uid: i32,
    peeked: Vec<u8>,
    peeked_at: usize,
    pending: Vec<u8>,
    pending_at: usize,
    eof: bool,
    credit: Arc<Semaphore>,
    pending_acquire: Option<CreditAcquire>,
    pending_len: usize,
}

impl ClientStream {
    pub fn new(
        engine: Arc<Engine>,
        events: Arc<Events>,
        flow: FlowKey,
        uid: i32,
        rx: mpsc::Receiver<Inbound>,
    ) -> ClientStream {
        ClientStream {
            flow,
            events,
            terminal: Arc::new(AtomicBool::new(false)),
            rx,
            engine,
            uid,
            peeked: Vec::new(),
            peeked_at: 0,
            pending: Vec::new(),
            pending_at: 0,
            eof: false,
            credit: Arc::new(Semaphore::new(MAX_PENDING_WRITE)),
            pending_acquire: None,
            pending_len: 0,
        }
    }

    /// Shared write credit; `WriteBacklog` releases permits as bytes reach the
    /// stack, bounding the MITM write queue under a slow client.
    pub fn credit(&self) -> Arc<Semaphore> {
        Arc::clone(&self.credit)
    }

    pub async fn peek(&mut self, timeout: Duration) -> Vec<u8> {
        if !self.peeked.is_empty() || self.eof {
            return self.peeked.clone();
        }
        let first = match tokio::time::timeout(timeout, self.rx.recv()).await {
            Ok(Some(Inbound::Data(data))) => data,
            Ok(Some(Inbound::Eof)) | Ok(None) => {
                self.eof = true;
                return Vec::new();
            }
            // A timeout is not end of stream: the client may still send its
            // first byte, and the stream must remain usable afterwards.
            Err(_) => return Vec::new(),
        };
        self.take_peeked(first);
        while self.peeked.len() < PEEK_SIZE {
            match self.rx.try_recv() {
                Ok(Inbound::Data(data)) => self.take_peeked(data),
                Ok(Inbound::Eof) => {
                    self.eof = true;
                    break;
                }
                Err(_) => break,
            }
        }
        self.peeked.clone()
    }

    /// Extend the peek buffer until the ClientHello is complete or the bounded
    /// parser can no longer accept more data. Bytes remain available to reads.
    pub async fn peek_client_hello(&mut self, timeout: Duration) -> Vec<u8> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            match diting_sniffer_core::parse_client_hello(&self.peeked) {
                diting_sniffer_core::ClientHelloParse::Complete(_)
                | diting_sniffer_core::ClientHelloParse::Invalid => break,
                diting_sniffer_core::ClientHelloParse::NeedAtLeast(_) => {}
            }
            // The tolerant SNI parser reassembles across records and
            // skips interleaved ChangeCipherSpec records; a hello it has
            // finished with needs no more bytes even when the strict ALPN
            // parser above still asks for them.
            if self.peeked.first() == Some(&0x16)
                && diting_sniffer_core::parse_tls_server_names_state(&self.peeked).1
                    != diting_sniffer_core::SniState::NeedMore
            {
                break;
            }
            if self.peeked.len() >= PEEK_SIZE || self.eof {
                break;
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, self.rx.recv()).await {
                Ok(Some(Inbound::Data(data))) => self.take_peeked(data),
                Ok(Some(Inbound::Eof)) | Ok(None) => {
                    self.eof = true;
                    break;
                }
                // Keep every byte already peeked for a lossless replay when
                // the ClientHello does not finish within its budget.
                Err(_) => break,
            }
        }
        self.peeked.clone()
    }

    /// Extend the peek buffer until the HTTP request headers are
    /// complete (or the sniff verdict is decided), so a Host header
    /// arriving in a later segment is judged with the request line.
    /// Bytes remain available to reads.
    pub async fn peek_http(&mut self, timeout: Duration) -> Vec<u8> {
        if self.peeked.is_empty() && !self.eof {
            // No `peek` ran first: take the opening segment so the
            // loop has something to judge.
            match tokio::time::timeout(timeout, self.rx.recv()).await {
                Ok(Some(Inbound::Data(data))) => self.take_peeked(data),
                Ok(Some(Inbound::Eof)) | Ok(None) => {
                    self.eof = true;
                    return Vec::new();
                }
                // A timeout is not end of stream; keep the stream usable.
                Err(_) => return Vec::new(),
            }
        }
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if !diting_sniffer_core::classify(&self.peeked).incomplete {
                break;
            }
            if self.peeked.len() >= PEEK_SIZE || self.eof {
                break;
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, self.rx.recv()).await {
                Ok(Some(Inbound::Data(data))) => self.take_peeked(data),
                Ok(Some(Inbound::Eof)) | Ok(None) => {
                    self.eof = true;
                    break;
                }
                Err(_) => break,
            }
        }
        self.peeked.clone()
    }

    fn take_peeked(&mut self, data: Vec<u8>) {
        let room = PEEK_SIZE.saturating_sub(self.peeked.len());
        let take = data.len().min(room);
        self.peeked.extend_from_slice(&data[..take]);
        if take < data.len() {
            // `peek_client_hello` can consume several inbound chunks after the
            // bounded peek buffer is full. Preserve every overflow chunk in
            // arrival order instead of replacing a previously queued suffix.
            if self.pending_at == self.pending.len() {
                self.pending.clear();
                self.pending_at = 0;
            } else if self.pending_at > 0 {
                self.pending.drain(..self.pending_at);
                self.pending_at = 0;
            }
            self.pending.extend_from_slice(&data[take..]);
        }
    }

    pub fn peeked(&self) -> &[u8] {
        &self.peeked
    }

    pub fn close_write(&mut self) {
        if !self.terminal.swap(true, Ordering::AcqRel) {
            self.events.push_command(Event::CloseWrite(self.flow));
        }
    }

    pub fn abort(&mut self) {
        if !self.terminal.swap(true, Ordering::AcqRel) {
            self.events.push_command(Event::Abort(self.flow));
        }
    }

    pub fn abort_handle(&self) -> AbortHandle {
        AbortHandle {
            events: Arc::clone(&self.events),
            flow: self.flow,
            terminal: Arc::clone(&self.terminal),
        }
    }

    fn take(&mut self, buf: &mut ReadBuf<'_>, from: Source) -> bool {
        let (data, at) = match from {
            Source::Peek => (&self.peeked, &mut self.peeked_at),
            Source::Pending => (&self.pending, &mut self.pending_at),
        };
        let rest = &data[*at..];
        if rest.is_empty() {
            return false;
        }
        let take = rest.len().min(buf.remaining());
        buf.put_slice(&rest[..take]);
        *at += take;
        true
    }

    fn refill(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        loop {
            match self.rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Inbound::Data(data))) => {
                    self.pending = data;
                    self.pending_at = 0;
                    if self.pending.is_empty() {
                        continue;
                    }
                    return Poll::Ready(());
                }
                Poll::Ready(Some(Inbound::Eof)) | Poll::Ready(None) => {
                    self.eof = true;
                    return Poll::Ready(());
                }
            }
        }
    }
}

#[derive(Clone, Copy)]
enum Source {
    Peek,
    Pending,
}

pub struct AbortHandle {
    events: Arc<Events>,
    flow: FlowKey,
    terminal: Arc<AtomicBool>,
}

impl AbortHandle {
    pub fn abort(&self) {
        self.terminal.store(true, Ordering::Release);
        self.events.push_command(Event::Abort(self.flow));
    }

    pub fn close_write(&self) {
        if !self.terminal.swap(true, Ordering::AcqRel) {
            self.events.push_command(Event::CloseWrite(self.flow));
        }
    }
}

impl Drop for ClientStream {
    fn drop(&mut self) {
        if !self.terminal.swap(true, Ordering::AcqRel) {
            self.events.push_command(Event::CloseWrite(self.flow));
        }
    }
}

impl AsyncRead for ClientStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.take(buf, Source::Peek) || this.take(buf, Source::Pending) {
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            match this.refill(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(()) => continue,
            }
        }
    }
}

impl AsyncWrite for ClientStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let want = data.len().min(MAX_PENDING_WRITE);
        if this.pending_acquire.is_none() {
            match Arc::clone(&this.credit).try_acquire_many_owned(want as u32) {
                Ok(permit) => return this.commit_write(permit, data, want),
                Err(TryAcquireError::Closed) => return Poll::Ready(Err(write_closed())),
                Err(TryAcquireError::NoPermits) => {
                    this.pending_acquire = Some(Box::pin(
                        Arc::clone(&this.credit).acquire_many_owned(want as u32),
                    ));
                    this.pending_len = want;
                }
            }
        }
        loop {
            let pending_len = this.pending_len;
            let polled = {
                let pending = this
                    .pending_acquire
                    .as_mut()
                    .expect("a pending credit acquire exists");
                pending.as_mut().poll(cx)
            };
            match polled {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(_)) => {
                    this.pending_acquire = None;
                    return Poll::Ready(Err(write_closed()));
                }
                Poll::Ready(Ok(permit)) => {
                    this.pending_acquire = None;
                    if pending_len == want {
                        return this.commit_write(permit, data, want);
                    }
                    // The written slice changed across a Pending poll; return
                    // the old reservation and acquire the right amount.
                    drop(permit);
                    match Arc::clone(&this.credit).try_acquire_many_owned(want as u32) {
                        Ok(permit) => return this.commit_write(permit, data, want),
                        Err(TryAcquireError::Closed) => return Poll::Ready(Err(write_closed())),
                        Err(TryAcquireError::NoPermits) => {
                            this.pending_acquire = Some(Box::pin(
                                Arc::clone(&this.credit).acquire_many_owned(want as u32),
                            ));
                            this.pending_len = want;
                        }
                    }
                }
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.close_write();
        Poll::Ready(Ok(()))
    }
}

impl ClientStream {
    fn commit_write(
        &mut self,
        permit: OwnedSemaphorePermit,
        data: &[u8],
        want: usize,
    ) -> Poll<std::io::Result<usize>> {
        let owned = data[..want].to_vec();
        let event = Event::Write(self.flow, owned, Some(Arc::clone(&self.credit)));
        if !self.events.try_push_command(event) {
            drop(permit);
            return Poll::Ready(Err(write_closed()));
        }
        permit.forget();
        self.engine.traffic().record(self.uid, 0, want as i64);
        Poll::Ready(Ok(want))
    }
}

fn write_closed() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::BrokenPipe,
        "MITM write queue is closed or full",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netstack::TcpKey;
    use crate::tunnel::dnsflow::Inbound;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn key() -> TcpKey {
        TcpKey::new(
            "10.0.0.1:443".parse().expect("local"),
            "10.0.0.2:1234".parse().expect("remote"),
        )
    }

    fn flow() -> FlowKey {
        FlowKey::new(key(), 0)
    }

    fn stream(rx: mpsc::Receiver<Inbound>) -> ClientStream {
        ClientStream::new(
            Arc::new(Engine::new()),
            Arc::new(Events::new(4)),
            flow(),
            1000,
            rx,
        )
    }

    #[test]
    fn dropping_a_stream_emits_close_write_once() {
        let events = Arc::new(Events::new(8));
        let (_tx, rx) = mpsc::channel(4);
        let stream = ClientStream::new(
            Arc::new(Engine::new()),
            Arc::clone(&events),
            flow(),
            1000,
            rx,
        );
        drop(stream);
        assert!(matches!(
            events.pop(Duration::ZERO),
            Some(Event::CloseWrite(event_flow)) if event_flow == flow()
        ));
        assert!(events.pop(Duration::ZERO).is_none());
    }

    #[test]
    fn explicit_terminal_events_suppress_the_drop_event() {
        for abort in [false, true] {
            let events = Arc::new(Events::new(8));
            let (_tx, rx) = mpsc::channel(4);
            let mut stream = ClientStream::new(
                Arc::new(Engine::new()),
                Arc::clone(&events),
                flow(),
                1000,
                rx,
            );
            if abort {
                stream.abort();
            } else {
                stream.close_write();
            }
            drop(stream);
            let event = events.pop(Duration::ZERO).expect("one terminal event");
            match (abort, event) {
                (true, Event::Abort(event_flow)) | (false, Event::CloseWrite(event_flow)) => {
                    assert_eq!(event_flow, flow());
                }
                other => panic!("unexpected event: {:?}", other.1),
            }
            assert!(events.pop(Duration::ZERO).is_none());
        }
    }

    #[test]
    fn an_abort_handle_still_aborts_after_the_stream_has_dropped() {
        let events = Arc::new(Events::new(8));
        let (_tx, rx) = mpsc::channel(4);
        let stream = ClientStream::new(
            Arc::new(Engine::new()),
            Arc::clone(&events),
            flow(),
            1000,
            rx,
        );
        let handle = stream.abort_handle();
        drop(stream);
        handle.abort();
        assert!(matches!(
            events.pop(Duration::ZERO),
            Some(Event::CloseWrite(_))
        ));
        assert!(matches!(
            events.pop(Duration::ZERO),
            Some(Event::Abort(event_flow)) if event_flow == flow()
        ));
        assert!(events.pop(Duration::ZERO).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn writes_wait_for_credit_and_resume_when_the_backlog_releases_it() {
        let events = Arc::new(Events::new(8));
        let (_tx, rx) = mpsc::channel(4);
        let mut stream = ClientStream::new(
            Arc::new(Engine::new()),
            Arc::clone(&events),
            flow(),
            1000,
            rx,
        );
        let chunk = vec![b'x'; MAX_PENDING_WRITE];
        let written = stream.write(&chunk).await.expect("first chunk");
        assert_eq!(written, chunk.len());
        assert_eq!(stream.credit().available_permits(), 0);

        let blocked = tokio::time::timeout(Duration::from_millis(10), stream.write(b"tail")).await;
        assert!(
            blocked.is_err(),
            "the writer waits while credit is exhausted"
        );

        let event = events
            .pop(Duration::ZERO)
            .expect("the first write is queued");
        match event {
            Event::Write(queued_key, data, credit) => {
                assert_eq!(queued_key, flow());
                assert_eq!(data.len(), chunk.len());
                credit
                    .expect("write carries credit")
                    .add_permits(data.len());
            }
            other => panic!("unexpected event: {other:?}"),
        }
        let written = stream
            .write(b"tail")
            .await
            .expect("credit resumes the write");
        assert_eq!(written, 4);
        assert_eq!(stream.credit().available_permits(), MAX_PENDING_WRITE - 4);
    }

    #[tokio::test(start_paused = true)]
    async fn a_queued_write_reports_an_error_when_events_are_closed() {
        let events = Arc::new(Events::new(8));
        events.close();
        let (_tx, rx) = mpsc::channel(4);
        let mut stream = ClientStream::new(
            Arc::new(Engine::new()),
            Arc::clone(&events),
            flow(),
            1000,
            rx,
        );
        let error = stream.write(b"GET /").await.expect_err("closed queued");
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
        assert_eq!(
            stream.credit().available_permits(),
            MAX_PENDING_WRITE,
            "a failed write returns its credit reservation"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_command_queue_aborts_the_write_and_releases_credit() {
        let events = Arc::new(Events::new(4));
        let mut pushed = 0usize;
        while events.try_push_command(Event::Write(flow(), Vec::new(), None)) {
            pushed += 1;
            assert!(pushed < 100_000, "the command queue must stay bounded");
        }
        assert_eq!(events.command_dropped(), 1);
        let (_tx, rx) = mpsc::channel(4);
        let mut stream = ClientStream::new(
            Arc::new(Engine::new()),
            Arc::clone(&events),
            flow(),
            1000,
            rx,
        );
        let error = stream
            .write(b"response bytes")
            .await
            .expect_err("a full queue rejects the write");
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
        assert_eq!(
            stream.credit().available_permits(),
            MAX_PENDING_WRITE,
            "the aborted write must not consume credit"
        );
        assert_eq!(events.command_aborts(), 2);
        assert_eq!(events.command_dropped(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_missing_first_byte_times_out_without_marking_eof() {
        let (tx, rx) = mpsc::channel(4);
        let mut stream = stream(rx);
        let started = tokio::time::Instant::now();
        let peeked = stream.peek(FIRST_BYTE_TIMEOUT).await;
        assert!(peeked.is_empty());
        assert!(
            started.elapsed() >= FIRST_BYTE_TIMEOUT,
            "the first byte waits for its full budget"
        );

        tx.send(Inbound::Data(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n".to_vec()))
            .await
            .expect("send after the timeout");
        let mut buf = [0u8; 32];
        let read = stream.read(&mut buf).await.expect("read after timeout");
        assert!(read > 0, "a timed-out peek must not poison the stream");
    }

    #[tokio::test(start_paused = true)]
    async fn a_partial_client_hello_times_out_and_replays_every_byte() {
        let (tx, rx) = mpsc::channel(4);
        let mut stream = stream(rx);
        let hello = hello_with_alpn("example.test", &[b"h2", b"http/1.1"]);
        let split = 10;
        tx.send(Inbound::Data(hello[..split].to_vec()))
            .await
            .expect("send the partial hello");
        let started = tokio::time::Instant::now();
        let peeked = stream.peek_client_hello(PEEK_TIMEOUT).await;
        assert_eq!(peeked, hello[..split]);
        assert!(
            started.elapsed() >= PEEK_TIMEOUT,
            "the ClientHello waits for its full budget"
        );

        tx.send(Inbound::Data(hello[split..].to_vec()))
            .await
            .expect("send the rest");
        drop(tx);
        let mut all = Vec::new();
        stream.read_to_end(&mut all).await.expect("replay");
        assert_eq!(all, hello, "no peeked byte is lost after a timeout");
    }

    #[tokio::test(start_paused = true)]
    async fn a_split_client_hello_is_complete_after_the_second_chunk() {
        let (tx, rx) = mpsc::channel(4);
        let mut stream = stream(rx);
        let hello = hello_with_alpn("large.example.test", &[b"h2", b"http/1.1"]);
        let split = 17;
        tx.send(Inbound::Data(hello[..split].to_vec()))
            .await
            .expect("send the first fragment");
        let rest = hello[split..].to_vec();
        let task = tokio::spawn(async move {
            tokio::task::yield_now().await;
            tx.send(Inbound::Data(rest)).await.expect("send the rest");
        });
        let peeked = stream.peek_client_hello(PEEK_TIMEOUT).await;
        task.await.expect("sender task");
        assert_eq!(peeked, hello);
        let mut all = Vec::new();
        stream.read_to_end(&mut all).await.expect("replay");
        assert_eq!(all, hello);
    }

    fn hello_with_alpn(host: &str, protocols: &[&[u8]]) -> Vec<u8> {
        let mut extensions = Vec::new();
        let mut sni = Vec::new();
        sni.extend_from_slice(&(host.len() as u16 + 3).to_be_bytes());
        sni.push(0x00);
        sni.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni.extend_from_slice(host.as_bytes());
        extensions.extend_from_slice(&0x0000u16.to_be_bytes());
        extensions.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&sni);
        if !protocols.is_empty() {
            let mut list = Vec::new();
            for protocol in protocols {
                list.push(protocol.len() as u8);
                list.extend_from_slice(protocol);
            }
            let mut body = (list.len() as u16).to_be_bytes().to_vec();
            body.extend_from_slice(&list);
            extensions.extend_from_slice(&0x0010u16.to_be_bytes());
            extensions.extend_from_slice(&(body.len() as u16).to_be_bytes());
            extensions.extend_from_slice(&body);
        }
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0x11; 32]);
        body.push(0);
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]);
        body.push(1);
        body.push(0);
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);
        let mut handshake = vec![0x01];
        handshake.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        handshake.extend_from_slice(&body);
        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }
}
