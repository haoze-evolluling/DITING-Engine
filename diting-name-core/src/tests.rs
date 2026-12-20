use super::*;

#[test]
fn valid_parsed_name_rejects_empty_labels_and_bad_bytes() {
    assert!(valid_parsed_name("example.com"));
    assert!(valid_parsed_name("under_score.example"));
    assert!(!valid_parsed_name(""));
    assert!(!valid_parsed_name(".leading"));
    assert!(!valid_parsed_name("trailing."));
    assert!(!valid_parsed_name("a..b"));
    assert!(!valid_parsed_name("Upper.Case"));
    assert!(!valid_parsed_name("bad/name"));
    assert!(!valid_parsed_name(&"a".repeat(254)));
}

#[test]
fn ech_public_names_match_only_real_suffixes() {
    assert!(is_ech_public_name("cloudflare-ech.com"));
    assert!(is_ech_public_name("x.Cloudflare-ECH.com."));
    assert!(!is_ech_public_name("cloudflare-ech.com.evil.com"));
    assert!(!is_ech_public_name("notcloudflare-ech.com"));
    assert!(!is_ech_public_name(""));
}
