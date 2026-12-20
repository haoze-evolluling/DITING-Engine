//! HTTP Host extraction with tri-state completeness.
//! Ported from nora-adblock 1.7.0 (GPL-3.0) `rust/packet/src/http.rs`.
//! Modifications: returns normalized candidates instead of a single
//! borrowed slice; keeps the legacy `looks_like_http_request` /
//! `parse_http_host` / `go_trim_space_bytes` wrappers for the FFI
//! payload and existing corpus; shares hostname normalization with the
//! TLS parser through `name`.
//!
//! Headers split across TCP segments used to fail on the first packet
//! and the flow was then cached allow; the state machine distinguishes
//! "definitely not HTTP / complete headers with no host" from "still
//! arriving", so callers wait instead of pinning a verdict on a
//! fragment. Duplicate Host headers and CONNECT/absolute-form
//! request-targets are collected as candidates: stacks disagree on
//! which one they route by, so callers block when any is blocked.

use crate::name::{clean_http_host, equal_fold_bytes, trim_space, Candidates};

/// Tri-state result of HTTP Host parsing, mirroring `SniState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpHostState {
    /// Not HTTP, or complete headers with no usable host.
    None,
    /// Looks like HTTP, headers incomplete, no Host yet (any
    /// candidates collected so far ride along).
    NeedMore,
    Found,
}

// Methods that decide the lenient "HTTP/0.9 request line" rule. A
// method outside this table is still judged when it carries a valid
// `HTTP/x.y` version token; it is only rejected when the version is
// missing or malformed, so custom WebDAV-ish methods are not skipped.
const HTTP_METHODS: &[&str] = &[
    "PROPFIND",
    "PROPPATCH",
    "MKCOL",
    "COPY",
    "MOVE",
    "LOCK",
    "UNLOCK",
    "REPORT",
    "SEARCH",
    "QUERY",
    "NOTIFY",
    "SUBSCRIBE",
    "POLL",
];

/// RFC 9110 token characters (legal method-name bytes).
fn is_token_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// A generic method: a 1..=64 byte token.
fn valid_method_token(method: &[u8]) -> bool {
    !method.is_empty() && method.len() <= 64 && method.iter().all(|&byte| is_token_char(byte))
}

fn known_method(method: &[u8]) -> bool {
    matches!(
        method,
        b"GET"
            | b"POST"
            | b"HEAD"
            | b"PUT"
            | b"DELETE"
            | b"OPTIONS"
            | b"PATCH"
            | b"CONNECT"
            | b"TRACE"
    ) || HTTP_METHODS
        .iter()
        .any(|&known| equal_fold_bytes(method, known))
}

/// `HTTP/<digit>[.<digit>]` version token (used for methods outside
/// the known table).
fn valid_http_version(version: &[u8]) -> bool {
    let Some(rest) = version.strip_prefix(b"HTTP/") else {
        return false;
    };
    let mut parts = rest.split(|&byte| byte == b'.');
    let major = parts.next().unwrap_or(b"");
    if major.is_empty() || !major.iter().all(u8::is_ascii_digit) {
        return false;
    }
    match (parts.next(), parts.next()) {
        (None, None) => true,
        (Some(minor), None) => !minor.is_empty() && minor.iter().all(u8::is_ascii_digit),
        _ => false,
    }
}

/// Whether a version token could still grow into a legal `HTTP/x.y`.
fn http_version_prefix(version: &[u8]) -> bool {
    if version.len() <= 5 {
        return b"HTTP/".starts_with(version);
    }
    version.starts_with(b"HTTP/")
        && version[5..]
            .iter()
            .all(|&byte| byte.is_ascii_digit() || byte == b'.')
}

/// h2c (cleartext HTTP/2 prior-knowledge) connection preface.
pub const H2C_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
/// Candidate marker returned with `NeedMore` for an h2c preface: the
/// `:authority` lives in an HPACK frame this parser cannot read, so
/// the caller must not pin an allow verdict. The marker is not a
/// hostname and never matches a rule.
pub const H2C_PREFACE_MARKER: &str = "h2c-preface.marker.invalid";

pub fn is_h2c_preface(bytes: &[u8]) -> bool {
    bytes.starts_with(H2C_PREFACE)
}

fn h2c_preface_prefix(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.len() < H2C_PREFACE.len() && H2C_PREFACE.starts_with(bytes)
}

/// Largest request head inspected; extra bytes are cut off and the
/// decision falls back to the candidates already collected.
pub const MAX_HTTP_HEAD: usize = 8192;

/// Whether `bytes` could still grow into an HTTP request line (a
/// generic token method, complete or still arriving, or the h2c
/// preface). Anything else is definitively not HTTP.
pub fn looks_http_prefix(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > 8192 {
        return false;
    }
    if is_h2c_preface(bytes) || h2c_preface_prefix(bytes) {
        return true;
    }
    for (index, &byte) in bytes.iter().enumerate() {
        if byte == b' ' || byte == b'\t' {
            return valid_method_token(&bytes[..index]);
        }
        if !is_token_char(byte) {
            return false;
        }
        if index >= 64 {
            return false;
        }
    }
    true
}

/// Extract every normalized Host candidate from a complete request.
pub fn parse_http_hosts(bytes: &[u8]) -> Candidates {
    let (candidates, state) = parse_http_hosts_state(bytes);
    if state == HttpHostState::Found {
        candidates
    } else {
        Candidates::new()
    }
}

/// [`parse_http_hosts`] plus the tri-state completeness signal.
///
/// Candidates, in order: the request-target authority (CONNECT
/// authority-form / absolute-form — a proxy routes by it, and RFC
/// 9112 says Host must be ignored when absolute-form is present),
/// then every Host header. Judging waits for the header block to
/// complete (usually the same packet) so a duplicate Host in the next
/// segment cannot hide; the 8KB cap still forces a decision on what
/// was collected.
///
/// Differentials handled: TAB as request-line separator, whitespace
/// before the Host colon (`Host : x`), obs-fold continuation of a Host
/// header, longer absolute-form schemes (`websocket://…`), and
/// pipelined requests in the same buffer. Content-Length bodies are
/// skipped; chunked bodies are not scanned. Pipelined requests must
/// carry an `HTTP/` version token, so an upload body that merely
/// starts with `GET ` is not judged as a request. At most 4 requests
/// are scanned.
pub fn parse_http_hosts_state(input: &[u8]) -> (Candidates, HttpHostState) {
    const MAX_REQUESTS: usize = 4;
    let truncated = input.len() > MAX_HTTP_HEAD;
    let mut bytes = if truncated {
        &input[..MAX_HTTP_HEAD]
    } else {
        input
    };
    let mut candidates = Candidates::new();
    for request_index in 0..MAX_REQUESTS {
        // h2c preface: not an HTTP/1.1 request (PRI carries no Host),
        // but its HPACK `:authority` is unreadable here. Report
        // NeedMore with the marker so the caller cannot pin allow.
        if is_h2c_preface(bytes) || (request_index == 0 && h2c_preface_prefix(bytes)) {
            if is_h2c_preface(bytes) {
                candidates.add(H2C_PREFACE_MARKER);
            }
            return (candidates, HttpHostState::NeedMore);
        }
        // Request line: METHOD SP/HT target [SP/HT HTTP/x.y]
        let mut separator = None;
        for (index, &byte) in bytes.iter().enumerate().take(65) {
            if byte == b' ' || byte == b'\t' {
                separator = Some(index);
                break;
            }
            if byte == b'\n' {
                break;
            }
        }
        let separator = match separator {
            Some(index) if index > 0 => index,
            _ => {
                if request_index == 0 && !truncated && looks_http_prefix(bytes) {
                    return (Candidates::new(), HttpHostState::NeedMore);
                }
                break;
            }
        };
        let method = &bytes[..separator];
        if !valid_method_token(method) {
            break;
        }
        let known = known_method(method);
        let mut rest = &bytes[separator..];
        while !rest.is_empty() && (rest[0] == b' ' || rest[0] == b'\t') {
            rest = &rest[1..];
        }
        let line_end = rest.iter().position(|&byte| byte == b'\n');
        let mut target_end = None;
        for (index, &byte) in rest.iter().enumerate() {
            if byte == b' ' || byte == b'\t' || byte == b'\n' {
                if byte != b'\n' {
                    target_end = Some(index);
                }
                break;
            }
        }
        let target: &[u8] = match (target_end, line_end) {
            (Some(end), found_line_end)
                if found_line_end.is_none() || end < found_line_end.unwrap() =>
            {
                if !known {
                    // A method outside the known table needs a legal
                    // HTTP/x.y version; otherwise the line is some other
                    // protocol that happens to look alike (EHLO/USER).
                    // While the version is still arriving, wait.
                    let version = version_token(&rest[end..]);
                    if !valid_http_version(version) {
                        if request_index == 0
                            && !truncated
                            && line_end.is_none()
                            && http_version_prefix(version)
                        {
                            return (Candidates::new(), HttpHostState::NeedMore);
                        }
                        let state = state_of(&candidates);
                        return (candidates, state);
                    }
                }
                if request_index > 0 && !version_token(&rest[end..]).starts_with(b"HTTP/") {
                    // Pipelined requests must carry the version token.
                    let state = state_of(&candidates);
                    return (candidates, state);
                }
                &rest[..end]
            }
            (_, Some(end)) if request_index == 0 && known => {
                // HTTP/0.9-style request line (no version). Methods
                // outside the known table are not accepted without one.
                let target = &rest[..end];
                match target.last() {
                    Some(&b'\r') => &target[..target.len() - 1],
                    _ => target,
                }
            }
            (_, Some(_)) if !known => {
                // Complete request line, unknown method, no version: not HTTP.
                let state = state_of(&candidates);
                return (candidates, state);
            }
            _ => {
                if request_index == 0 && !truncated {
                    return (Candidates::new(), HttpHostState::NeedMore);
                }
                let state = state_of(&candidates);
                return (candidates, state);
            }
        };
        let line_end = match line_end {
            Some(end) => end,
            None => {
                if request_index == 0 && !truncated {
                    return (Candidates::new(), HttpHostState::NeedMore);
                }
                let state = state_of(&candidates);
                return (candidates, state);
            }
        };
        // The request-target candidate comes first.
        if equal_fold_bytes(method, "CONNECT") {
            if let Some(host) = clean_http_host(target) {
                candidates.add(&host);
            }
        } else if !target.is_empty() && target[0] != b'/' {
            // Absolute-form only; origin-form ("/path") skips the scan.
            if let Some(scheme_end) = find_subslice(target, b"://") {
                if scheme_end > 0 && scheme_end <= 16 && valid_scheme(&target[..scheme_end]) {
                    let mut authority = &target[scheme_end + 3..];
                    if let Some(end) = authority
                        .iter()
                        .position(|&byte| byte == b'/' || byte == b'?' || byte == b'#')
                    {
                        authority = &authority[..end];
                    }
                    if let Some(at) = authority.iter().rposition(|&byte| byte == b'@') {
                        authority = &authority[at + 1..];
                    }
                    if let Some(host) = clean_http_host(authority) {
                        candidates.add(&host);
                    }
                }
            }
        }
        // Header lines until the empty line; collect every Host.
        let mut head = &rest[line_end + 1..];
        let mut complete = false;
        let mut previous_was_host = false;
        let mut content_length: i64 = -1;
        let mut chunked = false;
        while !head.is_empty() {
            let newline = head.iter().position(|&byte| byte == b'\n');
            let (mut line, next_head) = match newline {
                None => (head, &head[head.len()..]),
                Some(newline) => (&head[..newline], &head[newline + 1..]),
            };
            head = next_head;
            if line.last() == Some(&b'\r') {
                line = &line[..line.len() - 1];
            }
            if line.is_empty() {
                complete = true;
                break;
            }
            if line[0] == b' ' || line[0] == b'\t' {
                // obs-fold: a continuation of the Host header carries
                // the value some stacks route by.
                if previous_was_host {
                    if let Some(host) = clean_http_host(line) {
                        candidates.add(&host);
                    }
                }
            } else if let Some(value) = host_header_value(line) {
                previous_was_host = true;
                if let Some(host) = clean_http_host(value) {
                    candidates.add(&host);
                }
                // An unusable Host value does not end judging: another
                // candidate may still be the routed name.
            } else {
                previous_was_host = false;
                if line[0] == b'c' || line[0] == b'C' {
                    if let Some(value) = header_value(line, "content-length") {
                        content_length = atoi_bytes(value);
                    }
                } else if line[0] == b't' || line[0] == b'T' {
                    if let Some(value) = header_value(line, "transfer-encoding") {
                        if contains_fold(value, b"chunked") {
                            chunked = true;
                        }
                    }
                }
            }
            if newline.is_none() {
                break; // partial last line, headers may continue
            }
        }
        if !complete {
            if request_index == 0 && !truncated {
                // Candidates collected so far ride along: the caller
                // waits for more segments normally, but at its buffer
                // cap judges what was collected instead of pinning allow.
                return (candidates, HttpHostState::NeedMore);
            }
            let state = state_of(&candidates);
            return (candidates, state);
        }
        // A pipelined request may follow in the same buffer.
        if chunked || head.is_empty() {
            break;
        }
        if content_length > 0 {
            if content_length as usize >= head.len() {
                break; // the body fills the rest; the next request is a later segment
            }
            head = &head[content_length as usize..];
        }
        bytes = head;
    }
    let state = state_of(&candidates);
    (candidates, state)
}

fn state_of(candidates: &Candidates) -> HttpHostState {
    if candidates.is_empty() {
        HttpHostState::None
    } else {
        HttpHostState::Found
    }
}

/// Version token after the request-target (trimmed to its line).
fn version_token(rest: &[u8]) -> &[u8] {
    let mut version = rest;
    while !version.is_empty() && (version[0] == b' ' || version[0] == b'\t') {
        version = &version[1..];
    }
    if let Some(newline) = version.iter().position(|&byte| byte == b'\n') {
        version = &version[..newline];
    }
    if version.last() == Some(&b'\r') {
        version = &version[..version.len() - 1];
    }
    version
        .split(|&byte| byte == b' ' || byte == b'\t')
        .next()
        .unwrap_or(b"")
}

/// RFC 3986 scheme check.
fn valid_scheme(scheme: &[u8]) -> bool {
    if scheme.is_empty() || !scheme[0].is_ascii_alphabetic() {
        return false;
    }
    scheme[1..]
        .iter()
        .all(|&byte| byte.is_ascii_alphanumeric() || byte == b'+' || byte == b'-' || byte == b'.')
}

/// The value of a Host header line, allowing whitespace before the
/// colon (`Host : x` is rejected by the RFC but accepted by some
/// origin stacks).
fn host_header_value(line: &[u8]) -> Option<&[u8]> {
    let end = host_name_end(line)?;
    let mut rest = &line[end..];
    while !rest.is_empty() && (rest[0] == b' ' || rest[0] == b'\t') {
        rest = &rest[1..];
    }
    if rest.is_empty() || rest[0] != b':' {
        return None;
    }
    Some(&rest[1..])
}

/// Byte length of a case-folded `Host` header name at the start of
/// `line`. Decodes runes so the Go long-s fold (`Hoſt`, two bytes for
/// `ſ`) still identifies the header.
fn host_name_end(line: &[u8]) -> Option<usize> {
    const TARGET: [char; 4] = ['h', 'o', 's', 't'];
    let mut at = 0;
    for expected in TARGET {
        if at >= line.len() {
            return None;
        }
        let (rune, size) = decode_rune(&line[at..]);
        let folded = match rune {
            'A'..='Z' => rune.to_ascii_lowercase(),
            '\u{017F}' => 's',
            other => other,
        };
        if folded != expected {
            return None;
        }
        at += size;
    }
    Some(at)
}

/// The value of header `name` (lowercase) in `line`, trimmed.
fn header_value<'a>(line: &'a [u8], name: &str) -> Option<&'a [u8]> {
    if line.len() <= name.len() || !equal_fold_bytes(&line[..name.len()], name) {
        return None;
    }
    let mut rest = &line[name.len()..];
    while !rest.is_empty() && (rest[0] == b' ' || rest[0] == b'\t') {
        rest = &rest[1..];
    }
    if rest.is_empty() || rest[0] != b':' {
        return None;
    }
    Some(trim_space(&rest[1..]))
}

fn atoi_bytes(value: &[u8]) -> i64 {
    if value.is_empty() {
        return -1;
    }
    let mut number: i64 = 0;
    for &byte in value {
        if !byte.is_ascii_digit() {
            return -1;
        }
        number = number * 10 + i64::from(byte - b'0');
        if number > 1 << 30 {
            return -1;
        }
    }
    number
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn contains_fold(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if haystack.len() < needle_lower.len() {
        return false;
    }
    haystack.windows(needle_lower.len()).any(|window| {
        window
            .iter()
            .zip(needle_lower.iter())
            .all(|(&left, &right)| left.to_ascii_lowercase() == right)
    })
}

// ---------------------------------------------------------------------
// Legacy single-name interface (FFI payload and existing corpus).
// These keep the pre-port semantics: `looks_like_http_request` is the
// strict shape check, and `parse_http_host` returns the raw bytes of
// the first Host value. New callers use the tri-state parser above so
// every candidate is normalized and judged.

/// Whether `bytes` starts like an HTTP request in the legacy strict
/// shape (a method in the first 16 bytes, then ` /`).
pub fn looks_like_http_request(bytes: &[u8]) -> bool {
    if bytes.len() < 7 {
        return false;
    }
    for index in 0..bytes.len().min(16) {
        if bytes[index] == b' ' {
            return index + 2 < bytes.len() && bytes[index + 1] == b'/';
        }
        if !bytes[index].is_ascii_alphabetic() {
            return false;
        }
    }
    false
}

/// The raw first Host value (trimmed, port cut) for the FFI payload.
/// CRLF-terminated headers only; returns empty when none is found.
pub fn parse_http_host(bytes: &[u8]) -> &[u8] {
    let mut index = 0;
    while index < bytes.len() {
        let mut newline = None;
        for cursor in index..bytes.len().saturating_sub(1) {
            if bytes[cursor] == b'\r' && bytes[cursor + 1] == b'\n' {
                newline = Some(cursor);
                break;
            }
        }
        let Some(newline) = newline else {
            return &[];
        };
        let line = &bytes[index..newline];
        index = newline + 2;

        if line.is_empty() {
            return &[];
        }

        let Some(colon) = line.iter().position(|byte| *byte == b':') else {
            continue;
        };
        if colon == 0 {
            continue;
        }
        if !equal_fold_host(&line[..colon]) {
            continue;
        }
        let value = go_trim_space_bytes(&line[colon + 1..]);
        return match value.iter().position(|byte| *byte == b':') {
            Some(port) => &value[..port],
            None => value,
        };
    }
    &[]
}

fn equal_fold_host(name: &[u8]) -> bool {
    const TARGET: [char; 4] = ['h', 'o', 's', 't'];
    let mut position = 0;
    let mut index = 0;
    while position < name.len() {
        let (rune, size) = decode_rune(&name[position..]);
        let Some(expected) = TARGET.get(index) else {
            return false;
        };
        let folded = match rune {
            'A'..='Z' => rune.to_ascii_lowercase(),
            '\u{017F}' => 's',
            other => other,
        };
        if folded != *expected {
            return false;
        }
        position += size;
        index += 1;
    }
    index == TARGET.len()
}

/// Go `bytes.TrimSpace` over UTF-8 runes (the legacy parser used it).
pub fn go_trim_space_bytes(bytes: &[u8]) -> &[u8] {
    let mut start = 0;
    while start < bytes.len() {
        let (rune, size) = decode_rune(&bytes[start..]);
        if !rune.is_whitespace() {
            break;
        }
        start += size;
    }
    let mut end = bytes.len();
    while end > start {
        let (rune, size) = decode_last_rune(&bytes[start..end]);
        if !rune.is_whitespace() {
            break;
        }
        end -= size;
    }
    &bytes[start..end]
}

fn decode_rune(bytes: &[u8]) -> (char, usize) {
    let take = bytes.len().min(4);
    match std::str::from_utf8(&bytes[..take]) {
        Ok(text) => {
            let rune = text.chars().next().expect("non-empty slice");
            (rune, rune.len_utf8())
        }
        Err(error) if error.valid_up_to() > 0 => {
            let valid = &bytes[..error.valid_up_to()];
            let rune = std::str::from_utf8(valid)
                .expect("valid prefix")
                .chars()
                .next()
                .expect("non-empty prefix");
            (rune, rune.len_utf8())
        }
        Err(_) => ('\u{FFFD}', 1),
    }
}

fn decode_last_rune(bytes: &[u8]) -> (char, usize) {
    let start = bytes.len().saturating_sub(4);
    for index in start..bytes.len() {
        let (rune, size) = decode_rune(&bytes[index..]);
        if size == bytes.len() - index {
            return (rune, size);
        }
    }
    ('\u{FFFD}', 1)
}

#[cfg(test)]
mod tests;
