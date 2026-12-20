//! HTTP Host tri-state and candidate behaviour, ported from
//! nora-adblock 1.7.0 (GPL-3.0) `rust/packet/tests/packet.rs`
//! (`http_host_basic`, `http_host_differentials`,
//! `http_generic_method_and_h2c_r191`) plus the deterministic garbage
//! loop from `parsers_never_panic_on_garbage`.

use diting_sniffer_core::http::{
    is_h2c_preface, looks_http_prefix, parse_http_host, parse_http_hosts, parse_http_hosts_state,
    HttpHostState, H2C_PREFACE, H2C_PREFACE_MARKER,
};

fn hosts(request: &[u8]) -> Vec<String> {
    parse_http_hosts(request)
        .iter()
        .map(str::to_owned)
        .collect()
}

#[test]
fn defaults_and_tri_state() {
    let request = b"GET /x HTTP/1.1\r\nHost: Ads.Example.COM:8080\r\nUser-Agent: t\r\n\r\n";
    assert_eq!(hosts(request), vec!["ads.example.com"]);
    assert!(parse_http_hosts(b"garbage in garbage out").is_empty());
    assert_eq!(
        parse_http_hosts_state(b"GET /x HTTP/1.1\r\n").1,
        HttpHostState::NeedMore
    );
    assert_eq!(parse_http_hosts_state(b"GET").1, HttpHostState::NeedMore);
    assert_eq!(
        parse_http_hosts_state(b"XYZ / HTTP/1.1\r\n\r\n").1,
        HttpHostState::None
    );
    // complete headers, no host
    assert_eq!(
        parse_http_hosts_state(b"GET /x HTTP/1.1\r\nUser-Agent: t\r\n\r\n").1,
        HttpHostState::None
    );
}

#[test]
fn tolerated_request_forms() {
    // HTTP/0.9-style request line + Host
    assert_eq!(
        hosts(b"GET /x\r\nHost: ads.example.com\r\n\r\n"),
        vec!["ads.example.com"]
    );
    // TAB separator, whitespace before the colon, obs-fold, lowercase method
    assert_eq!(
        hosts(b"get\t/x\tHTTP/1.1\r\nHost : ads.example.com\r\n\r\n"),
        vec!["ads.example.com"]
    );
    assert_eq!(
        hosts(b"GET /x HTTP/1.1\r\nHost:\r\n ads.example.com\r\n\r\n"),
        vec!["ads.example.com"]
    );
    // userinfo-shaped and wildcard hosts
    assert_eq!(
        hosts(b"GET /x HTTP/1.1\r\nHost: x@ads.example.com\r\n\r\n"),
        vec!["ads.example.com"]
    );
    assert_eq!(
        hosts(b"GET /x HTTP/1.1\r\nHost: *.ads.example.com.\r\n\r\n"),
        vec!["ads.example.com"]
    );
    // WebDAV method
    assert_eq!(
        hosts(b"PROPFIND /x HTTP/1.1\r\nHost: ads.example.com\r\n\r\n"),
        vec!["ads.example.com"]
    );
}

#[test]
fn prefix_probe_distinguishes_protocols() {
    assert!(looks_http_prefix(b"GE"));
    assert!(looks_http_prefix(b"get /x"));
    // A generic token method may still be arriving.
    assert!(looks_http_prefix(b"XYZ"));
    assert!(!looks_http_prefix(b""));
    assert!(!looks_http_prefix(b"SSH-2.0-OpenSSH_9.6\r\n"));
    assert!(!looks_http_prefix(b"\x00\x01\x02"));
}

#[test]
fn parser_differentials_are_all_candidates() {
    // absolute-form authority AND Host both judged
    let request = b"GET http://ads.tracker.net/x HTTP/1.1\r\nHost: allowed.example.com\r\n\r\n";
    let (candidates, state) = parse_http_hosts_state(request);
    assert_eq!(state, HttpHostState::Found);
    assert_eq!(
        candidates.iter().collect::<Vec<_>>(),
        vec!["ads.tracker.net", "allowed.example.com"]
    );
    // CONNECT authority-form
    let request = b"CONNECT ads.tracker.net:443 HTTP/1.1\r\nHost: allowed.example.com\r\n\r\n";
    assert_eq!(
        hosts(request),
        vec!["ads.tracker.net", "allowed.example.com"]
    );
    // duplicate Host headers
    let request = b"GET /x HTTP/1.1\r\nHost: allowed.example.com\r\nHost: ads.tracker.net\r\n\r\n";
    assert_eq!(
        hosts(request),
        vec!["allowed.example.com", "ads.tracker.net"]
    );
    // absolute-form with userinfo and a long scheme
    assert_eq!(
        hosts(b"GET websocket://user@ads.tracker.net:8443/x HTTP/1.1\r\n\r\n"),
        vec!["ads.tracker.net"]
    );
    // pipelined second request
    let request = b"GET /a HTTP/1.1\r\nHost: allowed.example.com\r\nContent-Length: 3\r\n\r\nabcGET /b HTTP/1.1\r\nHost: ads.tracker.net\r\n\r\n";
    assert_eq!(
        hosts(request),
        vec!["allowed.example.com", "ads.tracker.net"]
    );
    // chunked bodies are not scanned
    let request = b"POST /a HTTP/1.1\r\nHost: allowed.example.com\r\nTransfer-Encoding: chunked\r\n\r\nGET /b HTTP/1.1\r\nHost: ads.tracker.net\r\n\r\n";
    assert_eq!(hosts(request), vec!["allowed.example.com"]);
    // a pipelined request without a version token is not judged
    let request = b"POST /a HTTP/1.1\r\nHost: allowed.example.com\r\nContent-Length: 0\r\n\r\nGET /b\r\nHost: ads.tracker.net\r\n\r\n";
    assert_eq!(hosts(request), vec!["allowed.example.com"]);
}

#[test]
fn incomplete_headers_keep_collected_candidates() {
    let request = b"GET http://ads.tracker.net/x HTTP/1.1\r\nUser-Agent: t\r\n";
    let (candidates, state) = parse_http_hosts_state(request);
    assert_eq!(state, HttpHostState::NeedMore);
    assert_eq!(candidates.first(), "ads.tracker.net");
    // A split header line carries no host yet: still NeedMore, and
    // the caller must wait rather than pin allow.
    assert_eq!(
        parse_http_hosts_state(b"GET /x HTTP/1.1\r\nHost: ad").1,
        HttpHostState::NeedMore
    );
    // A split record header is NeedMore too.
    assert_eq!(parse_http_hosts_state(b"G").1, HttpHostState::NeedMore);
}

#[test]
fn a_head_over_the_cap_judges_what_was_collected() {
    let mut request = b"GET /x HTTP/1.1\r\nHost: ads.example.com\r\nX-Pad: ".to_vec();
    request.extend_from_slice(&vec![b'a'; 9000]);
    let (candidates, state) = parse_http_hosts_state(&request);
    assert_eq!(candidates.first(), "ads.example.com");
    assert_eq!(state, HttpHostState::Found);
}

#[test]
fn generic_methods_need_a_version_token() {
    for request in [
        &b"FOOBAR /x HTTP/1.1\r\nHost: ads.example.com\r\n\r\n"[..],
        b"X-CUSTOM_1! /x HTTP/1.0\r\nHost: ads.example.com\r\n\r\n",
        b"m-SEARCH /x HTTP/1.1\r\nHost: ads.example.com\r\n\r\n",
        b"FOOBAR http://ads.tracker.net/x HTTP/1.1\r\n\r\n",
    ] {
        let (candidates, state) = parse_http_hosts_state(request);
        assert_eq!(state, HttpHostState::Found, "{request:?}");
        assert!(candidates.first().contains("ads."), "{request:?}");
    }
    // A look-alike protocol without a version is not HTTP.
    assert_eq!(
        parse_http_hosts_state(b"EHLO mail.example.com\r\n\r\n").1,
        HttpHostState::None
    );
    assert_eq!(
        parse_http_hosts_state(b"FOOBAR /x XYZ/1.1\r\nHost: ads.example.com\r\n\r\n").1,
        HttpHostState::None
    );
    // A method that is not a token is not HTTP.
    assert_eq!(
        parse_http_hosts_state(b"FOO@BAR /x HTTP/1.1\r\nHost: ads.example.com\r\n\r\n").1,
        HttpHostState::None
    );
    // A version still arriving keeps waiting.
    assert_eq!(
        parse_http_hosts_state(b"FOOBAR /x HT").1,
        HttpHostState::NeedMore
    );
    assert_eq!(
        parse_http_hosts_state(b"FOOBAR /x ").1,
        HttpHostState::NeedMore
    );
    assert!(looks_http_prefix(b"FOOBAR /x HTTP/1.1"));
}

#[test]
fn h2c_preface_is_never_pinned_as_allow() {
    let mut preface = H2C_PREFACE.to_vec();
    preface.extend_from_slice(&[0, 0, 4, 4, 0, 0, 0, 0, 0]); // SETTINGS frame head
    assert!(is_h2c_preface(&preface));
    assert!(looks_http_prefix(&preface));
    let (candidates, state) = parse_http_hosts_state(&preface);
    assert_eq!(state, HttpHostState::NeedMore);
    assert_eq!(candidates.first(), H2C_PREFACE_MARKER);
    // The preface split across segments.
    assert_eq!(
        parse_http_hosts_state(&H2C_PREFACE[..10]).1,
        HttpHostState::NeedMore
    );
    assert!(looks_http_prefix(&H2C_PREFACE[..10]));
}

#[test]
fn classify_reports_split_and_h2c() {
    use diting_sniffer_core::{classify, Kind};

    let split = classify(b"GET /x HTTP/1.1\r\nHost: ad");
    assert!(split.incomplete, "a split request header waits");
    // A partial Host value rides along for the caller to judge at its
    // buffer cap; the payload is already known to be HTTP.
    assert_eq!(split.kind, Kind::Http);
    assert_eq!(split.candidates, vec!["ad"]);

    let only_status_line = classify(b"GET /x");
    assert!(only_status_line.incomplete);
    assert!(only_status_line.candidates.is_empty());

    let complete = classify(b"GET /x HTTP/1.1\r\nHost: ads.example.com\r\n\r\n");
    assert_eq!(complete.kind, Kind::Http);
    assert!(!complete.incomplete);
    assert_eq!(complete.host, b"ads.example.com");

    let h2c = classify(H2C_PREFACE);
    assert!(h2c.h2c, "the preface keeps the caller probing");
    assert_eq!(h2c.kind, Kind::Unknown);
    assert!(h2c.candidates.is_empty());
}

#[test]
fn the_legacy_host_reader_is_unchanged() {
    // Kept for the FFI payload and the existing corpus.
    assert_eq!(
        parse_http_host(b"GET / HTTP/1.1\r\nHost:  ads.example.com:8080  \r\n\r\n"),
        b"ads.example.com"
    );
    assert_eq!(parse_http_host(b"GET / HTTP/1.1\nHost: x\n\n"), b"");
}

#[test]
fn the_parser_never_panics_on_garbage() {
    let mut state: u32 = 0x1234_5678;
    let mut next = move || {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        (state >> 24) as u8
    };
    let seeds: Vec<Vec<u8>> = vec![
        b"GET http://ads.example.com/x HTTP/1.1\r\nHost: a.example.com\r\n\r\n".to_vec(),
        b"CONNECT ads.example.com:443 HTTP/1.1\r\nHost: a.example.com\r\n\r\n".to_vec(),
        H2C_PREFACE.to_vec(),
        b"POST /a HTTP/1.1\r\nHost: a.example.com\r\nContent-Length: 3\r\n\r\nabc".to_vec(),
    ];
    for round in 0..3000 {
        let mut buffer: Vec<u8> = if round % 3 == 0 {
            (0..(next() as usize % 200)).map(|_| next()).collect()
        } else {
            let mut buffer = seeds[round % seeds.len()].clone();
            for _ in 0..(next() % 8) {
                if !buffer.is_empty() {
                    let index = next() as usize % buffer.len();
                    buffer[index] = next();
                }
            }
            if next() % 2 == 0 && !buffer.is_empty() {
                buffer.truncate(next() as usize % buffer.len());
            }
            buffer
        };
        if buffer.is_empty() {
            buffer.push(next());
        }
        let _ = looks_http_prefix(&buffer);
        let _ = parse_http_hosts_state(&buffer);
        let _ = parse_http_host(&buffer);
        let _ = diting_sniffer_core::classify(&buffer);
    }
}
