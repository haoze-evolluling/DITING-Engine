use super::*;

#[test]
fn the_request_frame_is_a_two_byte_big_endian_length_then_the_query() {
    let query = [0x12u8, 0x34, 0x56];
    assert_eq!(
        encode_length_prefixed(&query),
        Some(vec![0, 3, 0x12, 0x34, 0x56])
    );
    assert_eq!(encode_length_prefixed(&[]), Some(vec![0, 0]));
}

#[test]
fn queries_over_the_length_prefix_limit_are_rejected() {
    let max = vec![0xABu8; usize::from(u16::MAX)];
    let frame = encode_length_prefixed(&max).expect("65535 bytes fit");
    assert_eq!(&frame[..2], &[0xFF, 0xFF]);
    assert_eq!(frame.len(), 65_537);
    let mut out = vec![0u8; max.len() + 2];
    assert_eq!(frame_into(&max, &mut out), Some(65_537));

    let too_large = vec![0u8; usize::from(u16::MAX) + 1];
    assert_eq!(encode_length_prefixed(&too_large), None);
    let mut out = vec![0u8; too_large.len() + 2];
    assert_eq!(frame_into(&too_large, &mut out), None);
}

#[test]
fn frame_into_rejects_a_short_buffer() {
    let query = [1u8, 2, 3];
    let mut out = [0u8; 4];
    assert_eq!(frame_into(&query, &mut out), None);
    let mut out = [0u8; 5];
    assert_eq!(frame_into(&query, &mut out), Some(5));
    assert_eq!(out, [0, 3, 1, 2, 3]);
}

#[test]
fn tcp_lengths_are_unvalidated_but_dot_rejects_zero() {
    assert_eq!(tcp_response_length(&[]), None);
    assert_eq!(tcp_response_length(&[0x01]), None);
    assert_eq!(tcp_response_length(&[0x00, 0x00]), Some(0));
    assert_eq!(tcp_response_length(&[0xFF, 0xFF]), Some(65_535));
    assert_eq!(tcp_response_length(&[0x10, 0x00]), Some(4096));

    assert_eq!(
        dot_response_length(&[0x00, 0x00]),
        Some(DotLength::Invalid(0))
    );
    assert_eq!(
        dot_response_length(&[0x00, 0x05]),
        Some(DotLength::Valid(5))
    );
    assert_eq!(
        dot_response_length(&[0x10, 0x00]),
        Some(DotLength::Valid(4096))
    );
    assert_eq!(
        dot_response_length(&[0x10, 0x01]),
        Some(DotLength::Valid(4097))
    );
    assert_eq!(
        dot_response_length(&[0xFF, 0xFF]),
        Some(DotLength::Valid(65_535))
    );
}

#[test]
fn truncation_is_bit_one_of_the_high_flags_byte() {
    let mut raw = vec![0u8; 12];
    assert!(!is_truncated(&raw));
    raw[2] = 0x02;
    assert!(is_truncated(&raw));
    raw[2] = 0x84;
    assert!(!is_truncated(&raw));
    assert!(!is_truncated(&raw[..11]));
    assert!(!is_truncated(&[]));
}

#[test]
fn the_plain_initial_delay_prefers_a_positive_caller_value() {
    assert_eq!(initial_retry_delay_ns(0), TUNING.plain_retry_default_ns);
    assert_eq!(initial_retry_delay_ns(-1), TUNING.plain_retry_default_ns);
    assert_eq!(initial_retry_delay_ns(400_000_000), 400_000_000);
}

#[test]
fn the_first_deadline_is_clamped_to_the_query_budget() {
    assert_eq!(first_deadline_ns(1000, 400, 5000), 1400);
    assert_eq!(first_deadline_ns(1000, 400, 1200), 1200);
    assert_eq!(first_deadline_ns(1000, 400, 1400), 1400);
}

#[test]
fn the_retry_deadlines_double_then_use_the_remaining_budget() {
    assert_eq!(retry_deadline_ns(1400, 400, 5000, 0), Some(2200));
    assert_eq!(retry_deadline_ns(4800, 400, 5000, 0), Some(5000));
    assert_eq!(retry_deadline_ns(2200, 400, 5000, 1), Some(5000));
    assert_eq!(retry_deadline_ns(5000, 400, 5000, 0), None);
    assert_eq!(retry_deadline_ns(5001, 400, 5000, 1), None);
    assert_eq!(retry_deadline_ns(1000, 400, 5000, 2), None);
}
