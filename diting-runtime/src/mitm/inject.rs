use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use async_compression::tokio::bufread::{DeflateDecoder, GzipDecoder, ZlibDecoder};
use bytes::Bytes;
use diting_cosmetic_core::inject::Upstream;
use diting_cosmetic_core::Injector;
use futures_util::StreamExt;
use http::header::{HeaderMap, ACCEPT_ENCODING, CONTENT_ENCODING};
use http::Response;
use http_body_util::{BodyExt, StreamBody};
use hyper::body::{Body as HttpBody, Frame};
use tokio::io::{AsyncRead, AsyncReadExt, BufReader, ReadBuf};
use tokio_util::io::{ReaderStream, StreamReader};

use crate::mitm::http::{BoxError, ResponseBody};
use crate::mitm::limits::{limited_response_body, TransformPermit};

pub const READ_CHUNK: usize = 16 * 1024;

#[derive(Clone, Copy)]
pub struct InjectLimits {
    pub max_raw_bytes: usize,
    pub max_decompressed_bytes: usize,
}

impl InjectLimits {
    pub fn unbounded() -> InjectLimits {
        InjectLimits {
            max_raw_bytes: usize::MAX,
            max_decompressed_bytes: usize::MAX,
        }
    }
}

pub fn request_accepts_html(accept: &str) -> bool {
    accept.to_ascii_lowercase().contains("text/html")
}

pub fn is_html(content_type: &str) -> bool {
    content_type.to_ascii_lowercase().contains("text/html")
}

pub fn strip_accept_encoding(headers: &mut HeaderMap) {
    let accepts_html = headers
        .get_all(http::header::ACCEPT)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .any(request_accepts_html);
    if accepts_html {
        headers.remove(ACCEPT_ENCODING);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BodyEncoding {
    Identity,
    Gzip,
    Deflate,
    Unsupported,
}

fn response_encodings(headers: &HeaderMap) -> Option<Vec<String>> {
    let mut encodings = Vec::new();
    for value in headers.get_all(CONTENT_ENCODING) {
        let Ok(text) = value.to_str() else {
            return None;
        };
        for part in text.split(',') {
            let part = part.trim();
            if !part.is_empty() {
                encodings.push(part.to_ascii_lowercase());
            }
        }
    }
    Some(encodings)
}

pub fn encoding_is_identity(headers: &HeaderMap) -> bool {
    response_encodings(headers)
        .is_some_and(|encodings| encodings.iter().all(|encoding| encoding == "identity"))
}

fn response_encoding(headers: &HeaderMap) -> BodyEncoding {
    let encodings = response_encodings(headers);
    match encodings.as_deref() {
        Some([]) => BodyEncoding::Identity,
        Some([only]) if only == "identity" => BodyEncoding::Identity,
        Some([only]) if only == "gzip" => BodyEncoding::Gzip,
        Some([only]) if only == "deflate" => BodyEncoding::Deflate,
        _ => BodyEncoding::Unsupported,
    }
}

pub fn passthrough<B>(upstream: Response<B>) -> Response<ResponseBody>
where
    B: HttpBody<Data = Bytes> + Send + Unpin + 'static,
    B::Error: Into<BoxError>,
{
    let (parts, body) = upstream.into_parts();
    Response::from_parts(parts, passthrough_body(body))
}

pub fn passthrough_limited<B>(upstream: Response<B>, max_bytes: usize) -> Response<ResponseBody>
where
    B: HttpBody<Data = Bytes> + Send + Unpin + 'static,
    B::Error: Into<BoxError>,
{
    let (parts, body) = upstream.into_parts();
    let body = limited_response_body(
        passthrough_body(body),
        max_bytes,
        "response body exceeds limit",
    );
    Response::from_parts(parts, body)
}

fn passthrough_body<B>(body: B) -> ResponseBody
where
    B: HttpBody<Data = Bytes> + Send + Unpin + 'static,
    B::Error: Into<BoxError>,
{
    body.map_err(|error| -> BoxError { error.into() })
        .boxed_unsync()
}

pub async fn inject_html<B>(upstream: Response<B>, link: &str) -> Response<ResponseBody>
where
    B: HttpBody<Data = Bytes> + Send + Unpin + 'static,
    B::Error: Into<BoxError>,
{
    inject_html_limited(upstream, link, InjectLimits::unbounded(), None).await
}

pub async fn inject_html_limited<B>(
    upstream: Response<B>,
    link: &str,
    limits: InjectLimits,
    permit: Option<TransformPermit>,
) -> Response<ResponseBody>
where
    B: HttpBody<Data = Bytes> + Send + Unpin + 'static,
    B::Error: Into<BoxError>,
{
    let (mut parts, body) = upstream.into_parts();
    let encoding = response_encoding(&parts.headers);

    if matches!(encoding, BodyEncoding::Unsupported) {
        let body = limited_response_body(
            passthrough_body(body),
            limits.max_raw_bytes,
            "response body exceeds limit",
        );
        return Response::from_parts(parts, body);
    }

    let reader: Box<dyn AsyncRead + Send + Unpin> = match encoding {
        BodyEncoding::Gzip => Box::new(GzipDecoder::new(BufReader::new(body_reader(
            body,
            limits.max_raw_bytes,
        )))),
        BodyEncoding::Deflate => {
            match deflate_reader(body_reader(body, limits.max_raw_bytes)).await {
                Ok(reader) => reader,
                Err(error) if error.kind() == io::ErrorKind::TimedOut => {
                    return crate::mitm::local::gateway_timeout("upstream response timeout")
                }
                Err(error) => {
                    return crate::mitm::local::bad_gateway(&format!(
                        "response body read failed: {error}"
                    ))
                }
            }
        }
        BodyEncoding::Identity | BodyEncoding::Unsupported => {
            Box::new(body_reader(body, limits.max_raw_bytes))
        }
    };

    parts.headers.remove(http::header::CONTENT_LENGTH);
    parts.headers.remove(CONTENT_ENCODING);
    parts.headers.remove(http::header::TRANSFER_ENCODING);
    parts.headers.remove("content-security-policy");
    parts.headers.remove("content-security-policy-report-only");
    parts.headers.remove(http::header::ETAG);
    parts.headers.remove(http::header::LAST_MODIFIED);
    parts.headers.remove("content-md5");
    parts.headers.remove("digest");
    parts.headers.remove("content-digest");
    parts.headers.remove("repr-digest");

    let reader = InjectingReader::with_limit(
        reader,
        Injector::new(link.as_bytes().to_vec()),
        limits.max_decompressed_bytes,
    );
    let stream = ReaderStream::new(reader).map(|item| {
        item.map(Frame::data)
            .map_err(|error| -> BoxError { Box::new(error) })
    });
    let body: ResponseBody = StreamBody::new(stream).boxed_unsync();
    let body = match permit {
        Some(permit) => PermitBody {
            inner: body,
            _permit: permit,
        }
        .boxed_unsync(),
        None => body,
    };
    Response::from_parts(parts, body)
}

struct PermitBody {
    inner: ResponseBody,
    _permit: TransformPermit,
}

impl hyper::body::Body for PermitBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        Pin::new(&mut this.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

fn body_reader<B>(
    body: B,
    max_raw_bytes: usize,
) -> StreamReader<impl futures_util::Stream<Item = io::Result<Bytes>>, Bytes>
where
    B: HttpBody<Data = Bytes> + Send + Unpin + 'static,
    B::Error: Into<BoxError>,
{
    let stream = BodyExt::into_data_stream(body)
        .map(|item| {
            item.map_err(|error| {
                let error: BoxError = error.into();
                match error.downcast::<io::Error>() {
                    Ok(io_error) => *io_error,
                    Err(error) => io::Error::other(error),
                }
            })
        })
        .scan(0usize, move |total, item| {
            let result = match item {
                Ok(bytes) => {
                    *total = total.saturating_add(bytes.len());
                    if *total > max_raw_bytes {
                        Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "response body exceeds limit",
                        ))
                    } else {
                        Ok(bytes)
                    }
                }
                Err(error) => Err(error),
            };
            std::future::ready(Some(result))
        });
    StreamReader::new(stream)
}

pub fn is_zlib_stream(head: &[u8]) -> bool {
    if head.len() < 2 {
        return false;
    }
    let cmf = head[0];
    let flg = head[1];
    (cmf & 0x0f) == 8 && (cmf >> 4) <= 7 && (u16::from(cmf) * 256 + u16::from(flg)) % 31 == 0
}

async fn deflate_reader<R>(reader: R) -> io::Result<Box<dyn AsyncRead + Send + Unpin>>
where
    R: AsyncRead + Send + Unpin + 'static,
{
    let mut buffered = BufReader::new(reader);
    let mut head = Vec::with_capacity(2);
    while head.len() < 2 {
        let mut byte = [0u8; 1];
        if buffered.read(&mut byte).await? == 0 {
            break;
        }
        head.push(byte[0]);
    }
    let zlib = is_zlib_stream(&head);
    let restored = BufReader::new(std::io::Cursor::new(head).chain(buffered));
    if zlib {
        Ok(Box::new(ZlibDecoder::new(restored)))
    } else {
        Ok(Box::new(DeflateDecoder::new(restored)))
    }
}

pub struct InjectingReader<R> {
    inner: R,
    injector: Injector,
    pending: Vec<u8>,
    pending_at: usize,
    scratch: Vec<u8>,
    done: bool,
    read_total: usize,
    max_bytes: usize,
}

impl<R> InjectingReader<R> {
    pub fn new(inner: R, injector: Injector) -> InjectingReader<R> {
        InjectingReader::with_limit(inner, injector, usize::MAX)
    }

    pub fn with_limit(inner: R, injector: Injector, max_bytes: usize) -> InjectingReader<R> {
        InjectingReader {
            inner,
            injector,
            pending: Vec::new(),
            pending_at: 0,
            scratch: vec![0; READ_CHUNK],
            done: false,
            read_total: 0,
            max_bytes,
        }
    }

    pub fn injected(&self) -> bool {
        self.injector.injected()
    }

    fn take_injector_pending(&mut self) {
        let want = self.injector.pending_len();
        self.pending.resize(want, 0);
        let written = self.injector.pending_into(&mut self.pending);
        self.pending.truncate(written);
        self.pending_at = 0;
    }

    fn flush_pending(&mut self, buf: &mut ReadBuf<'_>) -> bool {
        let rest = &self.pending[self.pending_at..];
        if rest.is_empty() {
            return false;
        }
        let take = rest.len().min(buf.remaining());
        buf.put_slice(&rest[..take]);
        self.pending_at += take;
        if self.pending_at == self.pending.len() {
            self.pending.clear();
            self.pending_at = 0;
        }
        true
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for InjectingReader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.flush_pending(buf) {
                return Poll::Ready(Ok(()));
            }
            if this.injector.pending_len() > 0 {
                this.take_injector_pending();
                continue;
            }
            if this.done {
                return Poll::Ready(Ok(()));
            }

            let mut chunk = ReadBuf::new(&mut this.scratch);
            let read = Pin::new(&mut this.inner).poll_read(cx, &mut chunk);
            let n = match read {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => chunk.filled().len(),
            };
            if n > 0 {
                this.read_total = this.read_total.saturating_add(n);
                if this.read_total > this.max_bytes {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "decompressed response exceeds limit",
                    )));
                }
            }

            let upstream = if n == 0 {
                Upstream::EOF
            } else {
                Upstream::NONE
            };
            let outcome = this.injector.process(&mut this.scratch, n, upstream);
            let produced = outcome.out_len.min(this.scratch.len());
            let take = produced.min(buf.remaining());
            if take > 0 {
                buf.put_slice(&this.scratch[..take]);
            }
            this.pending.clear();
            this.pending_at = 0;
            if take < produced {
                this.pending
                    .extend_from_slice(&this.scratch[take..produced]);
            }
            if n == 0 && this.pending.is_empty() && this.injector.pending_len() == 0 {
                this.done = true;
            }
            if take > 0 || !this.pending.is_empty() {
                return Poll::Ready(Ok(()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[test]
    fn only_html_requests_lose_accept_encoding() {
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT_ENCODING, "gzip, br".parse().unwrap());
        headers.insert(http::header::ACCEPT, "text/html,*/*".parse().unwrap());
        strip_accept_encoding(&mut headers);
        assert!(headers.get(ACCEPT_ENCODING).is_none());

        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT_ENCODING, "gzip, br".parse().unwrap());
        headers.insert(http::header::ACCEPT, "application/json".parse().unwrap());
        strip_accept_encoding(&mut headers);
        assert_eq!(headers.get(ACCEPT_ENCODING).unwrap(), "gzip, br");
    }

    #[test]
    fn multi_field_accept_headers_are_checked_together() {
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT_ENCODING, "gzip, br".parse().unwrap());
        headers.append(http::header::ACCEPT, "application/json".parse().unwrap());
        headers.append(http::header::ACCEPT, "text/html,*/*".parse().unwrap());
        strip_accept_encoding(&mut headers);
        assert!(headers.get(ACCEPT_ENCODING).is_none());
    }

    #[test]
    fn multi_field_content_encodings_are_not_misread() {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_ENCODING, "identity".parse().unwrap());
        headers.append(CONTENT_ENCODING, "gzip".parse().unwrap());
        assert!(!encoding_is_identity(&headers));
        assert_eq!(response_encoding(&headers), BodyEncoding::Unsupported);

        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_ENCODING, "gzip".parse().unwrap());
        headers.append(CONTENT_ENCODING, "identity".parse().unwrap());
        assert!(!encoding_is_identity(&headers));
        assert_eq!(response_encoding(&headers), BodyEncoding::Unsupported);

        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_ENCODING, "identity".parse().unwrap());
        assert!(encoding_is_identity(&headers));
        assert_eq!(response_encoding(&headers), BodyEncoding::Identity);

        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_ENCODING, "gzip, identity".parse().unwrap());
        assert!(!encoding_is_identity(&headers));
        assert_eq!(response_encoding(&headers), BodyEncoding::Unsupported);

        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_ENCODING, "gzip".parse().unwrap());
        assert!(!encoding_is_identity(&headers));
        assert_eq!(response_encoding(&headers), BodyEncoding::Gzip);
    }

    #[test]
    fn html_detection_matches_on_the_substring() {
        assert!(is_html("text/html; charset=utf-8"));
        assert!(is_html("TEXT/HTML"));
        assert!(!is_html("text/css"));
        assert!(!is_html(""));
    }

    #[test]
    fn zlib_streams_are_told_apart_from_raw_deflate() {
        assert!(is_zlib_stream(&[0x78, 0x9c]));
        assert!(is_zlib_stream(&[0x78, 0x01]));
        assert!(!is_zlib_stream(&[0x78, 0x00]), "checksum must be valid");
        assert!(!is_zlib_stream(&[0x00, 0x01]), "CM must be 8");
        assert!(!is_zlib_stream(&[0x78]), "one byte cannot be sniffed");
    }

    async fn compressed(data: &[u8], zlib: bool) -> Vec<u8> {
        let cursor = std::io::Cursor::new(data.to_vec());
        let mut encoded = Vec::new();
        if zlib {
            async_compression::tokio::bufread::ZlibEncoder::new(cursor)
                .read_to_end(&mut encoded)
                .await
                .expect("zlib encode");
        } else {
            async_compression::tokio::bufread::DeflateEncoder::new(cursor)
                .read_to_end(&mut encoded)
                .await
                .expect("deflate encode");
        }
        encoded
    }

    #[tokio::test]
    async fn deflate_sniffing_waits_for_two_bytes_across_fragments() {
        let html = b"<html><head></head><body>ok</body></html>";
        for zlib in [true, false] {
            let encoded = compressed(html, zlib).await;
            assert!(encoded.len() > 2);
            let fragmented = Fragmented::new(vec![encoded[..1].to_vec(), encoded[1..].to_vec()], 1);
            let mut reader = deflate_reader(fragmented).await.expect("sniff deflate");
            let mut decoded = Vec::new();
            reader.read_to_end(&mut decoded).await.expect("decode");
            assert_eq!(decoded, html, "zlib={zlib}");
        }
    }

    struct FailingReader;

    impl AsyncRead for FailingReader {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "prefix read failed",
            )))
        }
    }

    #[tokio::test]
    async fn deflate_prefix_read_errors_are_propagated() {
        let error = match deflate_reader(FailingReader).await {
            Ok(_) => panic!("a failing prefix read must not be swallowed"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    }

    #[tokio::test]
    async fn the_adapter_splices_the_tag_into_a_streamed_body() {
        let html = b"<html><he".to_vec();
        let rest = b"ad><title>x</title></head></html>".to_vec();
        let reader = Fragmented::new(vec![html, rest], 7);
        let mut reader = InjectingReader::new(reader, Injector::new(b"<link rel=test>".to_vec()));
        let mut out = Vec::new();
        reader.read_to_end(&mut out).await.expect("read");
        assert_eq!(
            String::from_utf8(out).expect("utf-8"),
            "<html><head><link rel=test><title>x</title></head></html>"
        );
        assert!(reader.injected());
    }

    #[tokio::test]
    async fn an_injection_at_a_full_chunk_boundary_keeps_every_byte() {
        let filler = vec![b'a'; READ_CHUNK - 10];
        let mut page = filler.clone();
        page.extend_from_slice(b"<head></head><body>tail</body>");
        let mut reader = InjectingReader::new(
            Fragmented::new(vec![page.clone()], usize::MAX),
            Injector::new(b"<link rel=test>".to_vec()),
        );
        let mut out = Vec::new();
        reader.read_to_end(&mut out).await.expect("read");

        let mut expected = filler;
        expected.extend_from_slice(b"<head><link rel=test></head><body>tail</body>");
        assert_eq!(out, expected);
        assert_eq!(reader.injector.pending_len(), 0);
    }

    #[tokio::test]
    async fn an_injection_reader_errors_when_the_decompressed_budget_is_exceeded() {
        let page = vec![b'a'; READ_CHUNK + 8];
        let reader = Fragmented::new(vec![page], usize::MAX);
        let mut reader = InjectingReader::with_limit(
            reader,
            Injector::new(b"<link rel=test>".to_vec()),
            READ_CHUNK,
        );
        let mut out = Vec::new();
        let error = reader
            .read_to_end(&mut out)
            .await
            .expect_err("an oversized decoded stream fails");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    struct Fragmented {
        chunks: std::collections::VecDeque<Vec<u8>>,
        current: Vec<u8>,
        offset: usize,
        fragment: usize,
    }

    impl Fragmented {
        fn new(chunks: Vec<Vec<u8>>, fragment: usize) -> Fragmented {
            Fragmented {
                chunks: chunks.into_iter().collect(),
                current: Vec::new(),
                offset: 0,
                fragment,
            }
        }
    }

    impl AsyncRead for Fragmented {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            if this.offset >= this.current.len() {
                let Some(next) = this.chunks.pop_front() else {
                    return Poll::Ready(Ok(()));
                };
                this.current = next;
                this.offset = 0;
                if this.current.is_empty() {
                    return Poll::Ready(Ok(()));
                }
            }
            let rest = &this.current[this.offset..];
            let take = rest.len().min(buf.remaining()).min(this.fragment);
            buf.put_slice(&rest[..take]);
            this.offset += take;
            Poll::Ready(Ok(()))
        }
    }
}
