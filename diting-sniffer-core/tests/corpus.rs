use std::fs;
use std::path::{Path, PathBuf};

use diting_sniffer_core::http::{
    looks_http_prefix, looks_like_http_request, parse_http_host, parse_http_hosts_state,
    HttpHostState,
};
use diting_sniffer_core::tls::parse_client_hello_sni;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn rows(name: &str) -> Vec<Vec<String>> {
    let text = fs::read_to_string(fixtures().join(name)).expect("fixture is readable");
    text.lines()
        .skip(1)
        .filter(|line| !line.is_empty())
        .map(|line| line.split('\t').map(str::to_string).collect())
        .collect()
}

fn blob(text: &str) -> Vec<u8> {
    if text == "-" {
        return Vec::new();
    }
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).expect("hex"))
        .collect()
}

#[test]
fn sni_matches_the_old_parser() {
    let cases = rows("sni.tsv");
    assert!(cases.len() >= 100, "corpus shrank to {} rows", cases.len());
    for row in cases {
        let name = &row[0];
        let record = blob(&row[1]);
        let want = blob(&row[2]);
        assert_eq!(
            parse_client_hello_sni(&record),
            want.as_slice(),
            "{name}: sni differs"
        );
    }
}

#[test]
fn http_matches_the_old_sniffer() {
    let cases = rows("http.tsv");
    assert!(cases.len() >= 80, "corpus shrank to {} rows", cases.len());
    for row in cases {
        let name = &row[0];
        let request = blob(&row[1]);
        let want_looks = row[2] == "1";
        let want_host = blob(&row[3]);
        assert_eq!(
            looks_like_http_request(&request),
            want_looks,
            "{name}: looks_like_http_request differs"
        );
        assert_eq!(
            parse_http_host(&request),
            want_host.as_slice(),
            "{name}: Host differs"
        );

        // The tri-state parser must agree about what is HTTP at all:
        // a request the legacy shape check accepts and that carries a
        // host must yield that host as its first candidate.
        let (candidates, state) = parse_http_hosts_state(&request);
        // The legacy parser returns raw bytes, so only hostnames it
        // would accept are compared (e.g. `\xff\xfe` is normalized
        // away by the tri-state parser and yields no candidate).
        let legacy_hostname = want_host
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'.' || *byte == b'-');
        if want_looks && !want_host.is_empty() && legacy_hostname {
            // The tri-state parser keeps every candidate and waits for
            // a split header line, so a host it already collected may
            // come back as NeedMore; the legacy host must still be
            // among the candidates (`Host : x` adds one the legacy
            // first-match reader skipped).
            assert_ne!(state, HttpHostState::None, "{name}: tri-state differs");
            let legacy = String::from_utf8_lossy(&want_host).to_lowercase();
            assert!(
                candidates.iter().any(|name| name == legacy),
                "{name}: {legacy} missing from {candidates:?}"
            );
        }
        if want_looks {
            assert!(
                looks_http_prefix(&request),
                "{name}: prefix check regressed"
            );
        }
    }
}
