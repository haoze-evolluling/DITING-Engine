use super::*;

#[test]
fn keys_are_length_prefixed_in_field_order() {
    assert_eq!(
        build_key("", "com.example.app", "1.2.3.4", 443, 6, ""),
        "0:|15:com.example.app|7:1.2.3.4|443|6"
    );
    assert_eq!(
        build_key("blk|", "com.example.app", "1.2.3.4", 443, 6, "uid_blocked"),
        "4:blk||15:com.example.app|7:1.2.3.4|443|6|11:uid_blocked"
    );
    assert_eq!(build_key("", "", "", 0, 0, ""), "0:|0:|0:|0|0");
}

#[test]
fn ports_and_protocols_use_plain_decimal() {
    assert_eq!(
        build_key("", "a", "b", 65535, 17, ""),
        "0:|1:a|1:b|65535|17"
    );
    assert_eq!(build_key("", "a", "b", -1, -2, ""), "0:|1:a|1:b|-1|-2");
}

#[test]
fn unicode_is_preserved_byte_for_byte() {
    assert_eq!(
        build_key("", "名字", "例子.cn", 65535, 17, "原因|带竖线"),
        "0:|6:名字|9:例子.cn|65535|17|16:原因|带竖线"
    );
}

#[test]
fn field_boundaries_cannot_collide() {
    assert_ne!(
        build_key("", "blk|a", "b", 443, 6, ""),
        build_key("blk|", "a", "b", 443, 6, "")
    );
    assert_ne!(
        build_key("a", "bc", "d", 1, 6, ""),
        build_key("ab", "c", "d", 1, 6, "")
    );
    assert_ne!(
        build_key("", "a|b", "c", 1, 6, ""),
        build_key("", "a", "b|c", 1, 6, "")
    );
}
