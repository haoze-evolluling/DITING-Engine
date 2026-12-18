use std::path::{Path, PathBuf};

use super::*;

fn temp_path(name: &str) -> PathBuf {
    let mut path = std::env::temp_dir();
    path.push(format!("diting-mitm-{}-{}.txt", std::process::id(), name));
    let _ = fs::remove_file(&path);
    path
}

fn as_text(path: &Path) -> &str {
    path.to_str().expect("the temp path is UTF-8")
}

#[test]
fn allowed_uids_parse_like_the_go_csv() {
    let filter = Filter::new();
    assert!(!filter.has_allowed_uids());

    assert_eq!(filter.set_allowed_uids_csv("1001, 1002 ,1001"), 2);
    assert!(filter.has_allowed_uids());
    assert!(filter.is_uid_allowed(1001));
    assert!(filter.is_uid_allowed(1002));
    assert!(!filter.is_uid_allowed(1003));

    assert_eq!(filter.set_allowed_uids_csv("1a2,0,-3,abc"), 2);
    assert!(filter.is_uid_allowed(12));
    assert!(filter.is_uid_allowed(3));
    assert!(!filter.is_uid_allowed(32));

    assert_eq!(filter.set_allowed_uids_csv(""), 0);
    assert!(!filter.has_allowed_uids());
}

#[test]
fn overflowing_uids_are_rejected_instead_of_wrapped() {
    let filter = Filter::new();

    assert_eq!(
        filter.set_allowed_uids_csv("9223372036854775807,9223372036854775808,18446744073709551617"),
        1
    );
    assert!(filter.is_uid_allowed(i64::MAX));
    assert!(
        !filter.is_uid_allowed(1),
        "2^64 + 1 must not wrap into uid 1"
    );
}

#[test]
fn bypass_rules_drop_comments_and_normalize() {
    let filter = Filter::new();
    let count =
        filter.set_bypass_rules("  # comment\n// comment\n\n Example.COM \n*.blog.example\r\n\t\n");
    assert_eq!(count, 2);

    assert!(!filter.allows_interception("example.com", 0));
    assert!(!filter.allows_interception("www.example.com", 0));
    assert!(!filter.allows_interception("blog.example", 0));
    assert!(!filter.allows_interception("cdn.blog.example", 0));
    assert!(filter.allows_interception("other.org", 0));

    assert_eq!(filter.set_bypass_rules("other.org"), 1);
    assert!(filter.allows_interception("example.com", 0));
    assert!(!filter.allows_interception("other.org", 0));
}

#[test]
fn host_scope_keeps_sensitive_and_bypass_priority() {
    let filter = Filter::new();
    filter
        .set_host_list("example.com:443\n*.cdn.example.com\n!private.example.com")
        .expect("host list");
    assert!(filter.allows_interception_at("example.com", 443, 0));
    assert!(!filter.allows_interception_at("example.com", 80, 0));
    assert!(!filter.allows_interception_at("private.example.com", 443, 0));
    assert!(!filter.allows_interception_at("bank.example.com", 443, 0));
    assert!(!filter.allows_interception_at("1.2.3.4", 443, 0));
}

#[test]
fn sensitive_hosts_and_addresses_are_never_intercepted() {
    let filter = Filter::new();
    assert!(!filter.allows_interception("bank.com", 0));
    assert!(!filter.allows_interception("API.BANK.com:443", 0));
    assert!(!filter.allows_interception("1.2.3.4", 0));
    assert!(!filter.allows_interception(" ::1 ", 0));
    assert!(!filter.allows_interception(".", 0));

    assert!(filter.allows_interception("example.com", 0));
    assert!(filter.allows_interception(" Example.COM ", 0));
}

#[test]
fn blacklist_entries_expire() {
    let filter = Filter::new();
    let now = 1_700_000_000_000;

    let added = filter
        .blacklist("Example.COM ", "pinning", now)
        .expect("added");
    assert_eq!(added.host, "example.com");
    assert_eq!(added.reason, "pinning");
    assert_eq!(added.ttl_ms, DEFAULT_BLACKLIST_TTL_MS);
    assert!(added.write_error.is_none());

    assert_eq!(filter.blacklist_count(now), 1);
    assert_eq!(
        filter.blacklist_reason(" example.com ", now).as_deref(),
        Some("pinning")
    );
    assert!(!filter.allows_interception("example.com", now));

    assert!(filter
        .blacklist("example.com", "pinning", now + 1)
        .is_none());
    assert_eq!(filter.blacklist_count(now + 1), 1);

    let deadline = now + DEFAULT_BLACKLIST_TTL_MS;
    assert!(!filter.allows_interception("example.com", deadline - 1));
    assert!(filter.allows_interception("example.com", deadline));
    assert_eq!(filter.blacklist_count(deadline), 0);

    assert!(filter.blacklist("   ", "pinning", now).is_none());
}

#[test]
fn failure_streaks_blacklist_after_three_generic_errors() {
    let filter = Filter::new();
    let now = 1_000_000;

    let first = filter.record_failure("Example.COM", "connection reset by peer", now);
    assert!(first.recorded);
    assert_eq!((first.count, first.threshold), (1, 3));
    assert_eq!(first.host, "example.com");
    assert!(first.blacklist.is_none());
    assert!(filter.allows_interception("example.com", now));

    assert_eq!(
        filter.record_failure("example.com", "boom", now + 1).count,
        2
    );

    let third = filter.record_failure("example.com", "boom", now + 2);
    assert_eq!(third.count, 3);
    let added = third.blacklist.expect("the third failure blacklists");
    assert_eq!(added.reason, "handshake_failure (3 failures)");
    assert_eq!(added.host, "example.com");
    assert!(!filter.allows_interception("example.com", now + 2));

    assert_eq!(
        filter.blacklist_count(now + 2 + DEFAULT_BLACKLIST_TTL_MS - 1),
        1
    );
}

#[test]
fn a_rejected_certificate_blacklists_after_two_failures() {
    let filter = Filter::new();
    let now = 5_000_000;

    let first = filter.record_failure(
        "pinned.example",
        "remote error: tls: unknown certificate authority",
        now,
    );
    assert_eq!((first.count, first.threshold), (1, 2));
    assert!(first.blacklist.is_none());

    let second = filter.record_failure(
        "pinned.example",
        "remote error: tls: BAD CERTIFICATE",
        now + 1,
    );
    assert_eq!(second.count, 2);
    let added = second.blacklist.expect("the second failure blacklists");
    assert_eq!(added.reason, "cert_rejected (2 failures)");
}

#[test]
fn failure_streaks_restart_after_the_window() {
    let filter = Filter::new();
    let now = 9_000_000;

    filter.record_failure("example.com", "boom", now);
    filter.record_failure("example.com", "boom", now + 1);

    let counted = filter.record_failure("example.com", "boom", now + 1 + FAILURE_WINDOW_MS);
    assert_eq!(counted.count, 3);

    let restarted =
        filter.record_failure("example.com", "boom", now + 1 + 2 * FAILURE_WINDOW_MS + 1);
    assert_eq!(restarted.count, 1);
}

#[test]
fn an_empty_host_records_nothing() {
    let filter = Filter::new();
    let report = filter.record_failure("   ", "boom", 0);
    assert!(!report.recorded);
    assert!(!report.blacklisted);
    assert!(report.blacklist.is_none());
    assert_eq!(filter.blacklist_count(0), 0);
}

#[test]
fn remove_and_clear() {
    let filter = Filter::new();
    let now = 0;

    filter.blacklist("example.com", "pinning", now);
    filter.blacklist("other.com", "pinning", now);
    filter.record_failure("third.com", "boom", now);

    filter.remove_from_blacklist(" Example.com");
    assert_eq!(filter.blacklist_count(now), 1);
    assert!(filter.allows_interception("example.com", now));
    assert!(!filter.allows_interception("other.com", now));

    filter.clear_blacklist();
    assert_eq!(filter.blacklist_count(now), 0);
    assert!(filter.allows_interception("other.com", now));

    assert_eq!(filter.record_failure("third.com", "boom", now).count, 1);
}

#[test]
fn persistent_blacklist_round_trips() {
    let path = temp_path("persist");
    let now = 1_700_000_000_000;

    let filter = Filter::new();
    assert_eq!(filter.load_persistent(as_text(&path), now), 0);
    let added = filter
        .blacklist("Pinned.Example", "EV certificate", now)
        .expect("added");
    assert!(
        added.write_error.is_none(),
        "appending failed: {:?}",
        added.write_error
    );

    let written = fs::read_to_string(&path).expect("read the blacklist file");
    assert_eq!(
        written,
        format!(
            "pinned.example|{}|EV certificate\n",
            (now + DEFAULT_BLACKLIST_TTL_MS).div_euclid(1000)
        )
    );

    let reloaded = Filter::new();
    assert_eq!(reloaded.load_persistent(as_text(&path), now + 1_000), 1);
    assert_eq!(reloaded.blacklist_count(now + 1_000), 1);
    assert!(!reloaded.allows_interception("pinned.example", now + 1_000));
    assert_eq!(
        reloaded
            .blacklist_reason("pinned.example", now + 1_000)
            .as_deref(),
        Some("ev certificate")
    );

    let expired = Filter::new();
    let later = now + DEFAULT_BLACKLIST_TTL_MS;
    assert_eq!(expired.load_persistent(as_text(&path), later), 1);
    assert_eq!(expired.blacklist_count(later), 0);
    assert_eq!(expired.load_persistent(as_text(&path), later + 1), 0);
    assert_eq!(expired.blacklist_count(later + 1), 0);

    reloaded.clear_blacklist();
    assert_eq!(
        fs::read_to_string(&path).expect("read the blacklist file"),
        ""
    );
    let _ = fs::remove_file(&path);
}

#[test]
fn an_oversized_persistent_line_is_not_loaded_as_a_partial_host() {
    let path = temp_path("oversized-persist");
    let mut data = vec![b'x'; MAX_PERSISTED_BYTES + 32];
    data.extend_from_slice(b"\nvalid.example|9999999999|pinning\n");
    fs::write(&path, data).expect("write oversized fixture");

    let filter = Filter::new();
    assert_eq!(filter.load_persistent(as_text(&path), 1_700_000_000_000), 0);
    assert_eq!(filter.blacklist_count(1_700_000_000_000), 0);
    assert_eq!(
        fs::metadata(&path).expect("read rewritten file").len(),
        0,
        "oversized data is compacted without persisting a partial line"
    );
    let _ = fs::remove_file(&path);
}

#[test]
fn unique_hosts_cannot_grow_the_failure_table_past_its_cap() {
    let filter = Filter::new();
    let now = 1_000_000;

    for index in 0..=MAX_FAILURE_ENTRIES {
        filter.record_failure(
            &format!("flood-{index}.example"),
            "boom",
            now + index as i64,
        );
    }

    assert_eq!(filter.read().failures.len(), MAX_FAILURE_ENTRIES);

    let restarted =
        filter.record_failure("flood-0.example", "boom", now + MAX_FAILURE_ENTRIES as i64);
    assert_eq!(restarted.count, 1, "the oldest failure entry was evicted");
}

#[test]
fn unique_hosts_cannot_grow_the_blacklist_past_its_cap() {
    let filter = Filter::new();
    let now = 1_000_000;

    for index in 0..=MAX_BLACKLIST_ENTRIES {
        let host = format!("flood-{index}.example");
        assert!(
            filter
                .blacklist(&host, "pinning", now + index as i64)
                .is_some(),
            "{host} should enter the blacklist"
        );
    }

    let last = now + MAX_BLACKLIST_ENTRIES as i64;
    assert_eq!(filter.blacklist_count(last), MAX_BLACKLIST_ENTRIES);
    assert_eq!(filter.read().blacklist.len(), MAX_BLACKLIST_ENTRIES);
    assert!(
        !filter.is_blacklisted("flood-0.example", last),
        "the entry closest to expiry was evicted"
    );
    assert!(filter.is_blacklisted(&format!("flood-{MAX_BLACKLIST_ENTRIES}.example"), last));
}

#[test]
fn expired_entries_are_swept_when_the_tables_are_full() {
    let now = 1_000_000;

    let filter = Filter::new();
    for index in 0..MAX_FAILURE_ENTRIES {
        filter.record_failure(&format!("stale-{index}.example"), "boom", now);
    }
    let after_window = now + FAILURE_WINDOW_MS + 1;
    assert!(
        filter
            .record_failure("fresh.example", "boom", after_window)
            .recorded
    );
    assert_eq!(
        filter.read().failures.len(),
        1,
        "the expired failure window is dropped before evicting a live entry"
    );

    let filter = Filter::new();
    for index in 0..MAX_BLACKLIST_ENTRIES {
        assert!(filter
            .blacklist(&format!("stale-{index}.example"), "pinning", now)
            .is_some());
    }
    let after_ttl = now + DEFAULT_BLACKLIST_TTL_MS + 1;
    assert!(filter
        .blacklist("fresh.example", "pinning", after_ttl)
        .is_some());
    assert_eq!(
        filter.read().blacklist.len(),
        1,
        "the expired blacklist entries are dropped before evicting a live entry"
    );
    assert_eq!(filter.blacklist_count(after_ttl), 1);
}

#[test]
fn a_poisoned_lock_does_not_disable_the_filter() {
    let filter = Filter::new();
    filter.blacklist("example.com", "pinning", 0);

    let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = filter.state.write().expect("lock the filter state");
        panic!("poison the filter state");
    }));
    assert!(poisoned.is_err());
    assert!(filter.state.is_poisoned());

    assert_eq!(filter.set_allowed_uids_csv("42"), 1);
    assert!(filter.is_uid_allowed(42));
    assert!(filter.has_allowed_uids());
    assert_eq!(filter.set_bypass_rules("bypass.example"), 1);
    assert!(!filter.allows_interception("bypass.example", 0));
    assert!(!filter.allows_interception("example.com", 0));
    assert!(filter.is_blacklisted("example.com", 0));
    assert_eq!(filter.blacklist_count(0), 1);
    assert_eq!(
        filter.blacklist_reason("example.com", 0).as_deref(),
        Some("pinning")
    );
    assert!(filter.record_failure("other.example", "boom", 0).recorded);
    assert!(filter.blacklist("new.example", "pinning", 0).is_some());

    filter.remove_from_blacklist("example.com");
    assert!(!filter.is_blacklisted("example.com", 0));

    let path = temp_path("poison");
    assert_eq!(filter.load_persistent(as_text(&path), 0), 0);
    filter.clear_blacklist();
    assert_eq!(filter.blacklist_count(0), 0);
    let _ = fs::remove_file(&path);
}

#[test]
fn persistent_file_tolerates_comments_and_missing_fields() {
    let path = temp_path("tolerant");
    let now: i64 = 2_000_000_000_000;
    let valid: i64 = (now + 60_000).div_euclid(1000);
    let content = format!(
        "# comment\n\n  Mixed.Case.COM | {valid} | EV Certificate \n\
         no-expiry.example|not-a-number|pinning\n\
         missing-fields.example\n\
         empty-expiry.example|\n\
         |{valid}|no-host\n"
    );
    fs::write(&path, content).expect("write the fixture file");

    let filter = Filter::new();
    assert_eq!(filter.load_persistent(as_text(&path), now), 4);
    assert_eq!(filter.blacklist_count(now), 4);
    assert_eq!(
        filter.blacklist_reason("mixed.case.com", now).as_deref(),
        Some("ev certificate")
    );
    assert_eq!(
        filter.blacklist_reason("no-expiry.example", now).as_deref(),
        Some("pinning")
    );
    assert_eq!(
        filter
            .blacklist_reason("missing-fields.example", now)
            .as_deref(),
        Some("pinning")
    );
    assert_eq!(
        filter
            .blacklist_reason("empty-expiry.example", now)
            .as_deref(),
        Some("pinning")
    );
    let _ = fs::remove_file(&path);
}

#[test]
fn diagnostics_track_failure_blacklist_and_outcome_reasons() {
    let filter = Filter::new();
    filter.record_failure("generic.example", "connection reset", 0);
    filter.record_failure("pinned.example", "unknown certificate authority", 0);
    filter.blacklist("ev.example", "EV certificate", 0);
    filter.record_outcome("handshake_failed", "EV certificate");
    filter.record_outcome("allowed", "");

    let diagnostics = filter.diagnostics();
    assert_eq!(diagnostics.stats.failures, 2);
    assert_eq!(
        diagnostics.failure_reasons.get("handshake_failure"),
        Some(&1)
    );
    assert_eq!(diagnostics.failure_reasons.get("cert_rejected"), Some(&1));
    assert_eq!(
        diagnostics.blacklist_reasons.get("ev certificate"),
        Some(&1)
    );
    assert_eq!(
        diagnostics.outcomes.get("handshake_failed:EV certificate"),
        Some(&1)
    );
    assert_eq!(diagnostics.outcomes.get("allowed"), Some(&1));

    for _ in 0..3 {
        filter.record_failure("streak.example", "boom", 1);
    }
    let diagnostics = filter.diagnostics();
    assert_eq!(
        diagnostics.blacklist_reasons.get("handshake_failure"),
        Some(&1)
    );
}

#[test]
fn concurrent_persistence_writes_keep_every_entry_and_leave_no_temp_files() {
    use std::sync::Arc;

    let path = temp_path("concurrent");
    let now = 1_700_000_000_000;
    let filter = Arc::new(Filter::new());
    assert_eq!(filter.load_persistent(as_text(&path), now), 0);
    let mut threads = Vec::new();
    for worker in 0..8 {
        let filter = Arc::clone(&filter);
        threads.push(std::thread::spawn(move || {
            for index in 0..8 {
                let host = format!("worker-{worker}-{index}.example");
                assert!(filter
                    .blacklist(&host, "pinning", now + index as i64)
                    .is_some());
            }
        }));
    }
    for thread in threads {
        thread.join().expect("worker finishes");
    }
    let written = fs::read_to_string(&path).expect("read the blacklist file");
    let lines = written.lines().filter(|line| !line.is_empty()).count();
    assert_eq!(lines, 64, "every concurrent entry survives in the file");
    assert!(written.len() <= MAX_PERSISTED_BYTES + 64);
    let reloaded = Filter::new();
    assert_eq!(reloaded.load_persistent(as_text(&path), now), 64);
    assert_eq!(reloaded.blacklist_count(now), 64);

    let parent = path.parent().expect("temp dir");
    let stem = path
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or("");
    let leftovers = fs::read_dir(parent)
        .expect("list temp dir")
        .filter_map(Result::ok)
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with(&format!("{stem}.tmp."))
        })
        .count();
    assert_eq!(leftovers, 0, "no temporary snapshot files are left behind");
    let _ = fs::remove_file(&path);
}

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Rng {
        Rng(seed.max(1))
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next() % bound as u64) as usize
        }
    }
}

fn random_token(rng: &mut Rng, alphabet: &[u8], max_len: usize) -> String {
    let len = rng.below(max_len + 1);
    let mut text = String::new();
    for _ in 0..len {
        text.push(alphabet[rng.below(alphabet.len())] as char);
    }
    text
}

#[test]
fn randomized_filter_queries_and_updates_never_panic_and_stay_bounded() {
    let filter = Filter::new();
    let mut rng = Rng::new(0x0d17_1a67_0000_0001);
    let host_alphabet = b"abcxyz.-_:[]!@/*?0123456789 ";
    let rule_lines = [
        "*.example.com",
        "-skip.example.com",
        "example.com:443",
        "<ip-address>",
        "-<simple-hostname>",
        "bad host.test",
        "[::1",
        "x.test:99999",
        "@@bypass.test",
        "||public.test^",
        "*.a.test:8443,-api.a.test",
        "<unknown-token>",
        "# comment",
        "// comment",
    ];
    let mut rules = String::new();
    for _ in 0..16 {
        rules.push_str(rule_lines[rng.below(rule_lines.len())]);
        rules.push('\n');
    }
    let _ = filter.set_host_list_detailed(&rules);
    filter.set_bypass_rules(&rules);
    let errors = [
        "connection reset by peer",
        "remote error: tls: unknown certificate authority",
        "boom",
        "",
    ];
    let now = 1_700_000_000_000i64;
    for step in 0..2000 {
        let host = random_token(&mut rng, host_alphabet, 48);
        let port = match rng.below(4) {
            0 => 0,
            1 => 80,
            2 => 443,
            _ => rng.below(70_000) as u16,
        };
        let at = now + rng.below(100_000) as i64;
        let _ = filter.allows_interception_at(&host, port, at);
        let _ = filter.allows_interception_sniffed_at(&host, port, at);
        let _ = filter.host_matches_scope(&host, port);
        let _ = filter.host_matches_scope_sniffed(&host, port);
        let _ = filter.is_blacklisted(&host, at);
        let _ = filter.blacklist_reason(&host, at);
        match rng.below(8) {
            0 => {
                let _ = filter.record_failure(&host, errors[rng.below(errors.len())], at);
            }
            1 => {
                let _ = filter.blacklist(&host, "pinning", at);
            }
            2 => {
                filter.record_rejection_reason("EV certificate");
                filter.record_outcome("allowed", &host);
            }
            3 => {
                filter.remove_from_blacklist(&host);
            }
            4 => {
                filter.clear_blacklist();
            }
            _ => {}
        }
        if step % 256 == 0 {
            let _ = filter.set_host_list_detailed(&rules);
            filter.set_bypass_rules(&rules);
        }
        assert!(filter.read().failures.len() <= MAX_FAILURE_ENTRIES);
        assert!(filter.read().blacklist.len() <= MAX_BLACKLIST_ENTRIES);
        assert!(filter.blacklist_count(at) <= MAX_BLACKLIST_ENTRIES);
    }
    let diagnostics = filter.diagnostics();
    assert!(diagnostics.stats.interception_checks >= 4000);
}

#[test]
fn randomized_host_lists_and_globs_never_panic() {
    let mut rng = Rng::new(0x0d17_1a67_0000_0002);
    let alphabet = b"abcxyz.-_:[]!@/*?0123456789<>, ";
    let host_alphabet = b"abcxyz.-_:[]0123456789";
    for _ in 0..200 {
        let mut content = String::new();
        for _ in 0..=rng.below(8) {
            content.push_str(&random_token(&mut rng, alphabet, 40));
            content.push('\n');
        }
        let parsed = crate::hosts::HostList::parse_detailed(&content);
        let list = parsed.list;
        for _ in 0..20 {
            let host = random_token(&mut rng, host_alphabet, 32);
            let port = rng.below(70_000) as u16;
            let _ = list.matches(&host, port);
            let _ = list.matches_sniffed(&host, port);
            let _ = list.excludes(&host, port);
            assert!(list.len() <= content.len());
        }
        let pattern = random_token(&mut rng, b"ab*?.", 12);
        let name = random_token(&mut rng, b"ab.", 12);
        let _ = crate::hosts::glob(&pattern, &name);
    }
}

#[test]
fn randomized_persistent_files_never_panic_and_stay_bounded() {
    let mut rng = Rng::new(0x0d17_1a67_0000_0003);
    let now = 1_700_000_000_000i64;
    for case in 0..8 {
        let path = temp_path(&format!("random-persist-{case}"));
        let len = rng.below(4096);
        let mut bytes = Vec::with_capacity(len);
        for _ in 0..len {
            let choice = rng.below(10);
            bytes.push(match choice {
                0 => b'\n',
                1 => b'|',
                2 => b'#',
                3..=5 => b'0' + rng.below(10) as u8,
                _ => b'a' + rng.below(26) as u8,
            });
        }
        fs::write(&path, &bytes).expect("write randomized fixture");
        let filter = Filter::new();
        let loaded = filter.load_persistent(as_text(&path), now);
        assert!(loaded <= MAX_PERSISTED_LINES);
        assert!(filter.blacklist_count(now) <= MAX_BLACKLIST_ENTRIES);
        let size = fs::metadata(&path).expect("stat file").len() as usize;
        assert!(
            size <= MAX_PERSISTED_BYTES + 4096,
            "case {case} rewrote {size} bytes"
        );
        let _ = fs::remove_file(&path);
    }
}
