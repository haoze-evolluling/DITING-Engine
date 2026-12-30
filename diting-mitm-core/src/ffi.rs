#![allow(clippy::missing_safety_doc)]

use diting_ffi_core::{free_owned, text_argument as text, write_owned as write_payload};

use crate::filter::{FailureReport, Filter};
use crate::payload::{encode_diagnostics, encode_host_list_update, encode_report};

pub const ABI_VERSION: u32 = 1;

#[no_mangle]
pub extern "C" fn diting_mitm_abi_version() -> u32 {
    diting_ffi_core::guard(ABI_VERSION, || ABI_VERSION)
}

#[no_mangle]
pub extern "C" fn diting_mitm_new() -> *mut Filter {
    diting_ffi_core::guard(std::ptr::null_mut(), || {
        Box::into_raw(Box::new(Filter::new()))
    })
}

#[no_mangle]
pub unsafe extern "C" fn diting_mitm_free(handle: *mut Filter) {
    diting_ffi_core::guard((), || {
        if !handle.is_null() {
            drop(Box::from_raw(handle));
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn diting_mitm_free_bytes(pointer: *mut u8, length: usize) {
    diting_ffi_core::guard((), || {
        free_owned(pointer, length);
    })
}

#[no_mangle]
pub unsafe extern "C" fn diting_mitm_set_allowed_uids(
    handle: *const Filter,
    csv: *const u8,
    length: usize,
) -> u32 {
    diting_ffi_core::guard(0, || {
        let Some(filter) = handle.as_ref() else {
            return 0;
        };
        let Some(text) = text(csv, length) else {
            return 0;
        };
        filter.set_allowed_uids_csv(text).min(u32::MAX as usize) as u32
    })
}

#[no_mangle]
pub unsafe extern "C" fn diting_mitm_is_uid_allowed(handle: *const Filter, uid: i64) -> u32 {
    diting_ffi_core::guard(0, || {
        let Some(filter) = handle.as_ref() else {
            return 0;
        };
        u32::from(filter.is_uid_allowed(uid))
    })
}

#[no_mangle]
pub unsafe extern "C" fn diting_mitm_has_allowed_uids(handle: *const Filter) -> u32 {
    diting_ffi_core::guard(0, || {
        let Some(filter) = handle.as_ref() else {
            return 0;
        };
        u32::from(filter.has_allowed_uids())
    })
}

#[no_mangle]
pub unsafe extern "C" fn diting_mitm_set_bypass_rules(
    handle: *const Filter,
    content: *const u8,
    length: usize,
) -> u32 {
    diting_ffi_core::guard(0, || {
        let Some(filter) = handle.as_ref() else {
            return 0;
        };
        let Some(text) = text(content, length) else {
            return 0;
        };
        filter.set_bypass_rules(text).min(u32::MAX as usize) as u32
    })
}

#[no_mangle]
pub unsafe extern "C" fn diting_mitm_set_host_list(
    handle: *const Filter,
    content: *const u8,
    length: usize,
) -> u32 {
    diting_ffi_core::guard(0, || {
        let (Some(filter), Some(content)) = (handle.as_ref(), text(content, length)) else {
            return 0;
        };
        filter
            .set_host_list(content)
            .unwrap_or(0)
            .min(u32::MAX as usize) as u32
    })
}

#[no_mangle]
pub unsafe extern "C" fn diting_mitm_set_host_list_detailed(
    handle: *const Filter,
    content: *const u8,
    length: usize,
    payload_out: *mut *mut u8,
    payload_len: *mut usize,
) -> u32 {
    diting_ffi_core::guard(0, || {
        if payload_out.is_null() || payload_len.is_null() {
            return 0;
        }
        let update = match (handle.as_ref(), text(content, length)) {
            (Some(filter), Some(content)) => filter.set_host_list_detailed(content),
            _ => {
                write_payload(Vec::new(), payload_out, payload_len);
                return 0;
            }
        };
        let accepted = update.accepted.min(u32::MAX as usize) as u32;
        write_payload(encode_host_list_update(&update), payload_out, payload_len);
        accepted
    })
}

#[no_mangle]
pub unsafe extern "C" fn diting_mitm_diagnostics(
    handle: *const Filter,
    payload_out: *mut *mut u8,
    payload_len: *mut usize,
) -> u32 {
    diting_ffi_core::guard(0, || {
        if payload_out.is_null() || payload_len.is_null() {
            return 0;
        }
        let Some(filter) = handle.as_ref() else {
            write_payload(Vec::new(), payload_out, payload_len);
            return 0;
        };
        write_payload(
            encode_diagnostics(&filter.diagnostics()),
            payload_out,
            payload_len,
        );
        1
    })
}

#[no_mangle]
pub unsafe extern "C" fn diting_mitm_allows_interception(
    handle: *const Filter,
    host: *const u8,
    host_len: usize,
    now_ms: i64,
) -> u32 {
    diting_ffi_core::guard(0, || {
        let Some(filter) = handle.as_ref() else {
            return 0;
        };
        let Some(host) = text(host, host_len) else {
            return 0;
        };
        u32::from(filter.allows_interception(host, now_ms))
    })
}

#[no_mangle]
pub unsafe extern "C" fn diting_mitm_record_failure(
    handle: *const Filter,
    host: *const u8,
    host_len: usize,
    error: *const u8,
    error_len: usize,
    now_ms: i64,
    payload_out: *mut *mut u8,
    payload_len: *mut usize,
) {
    diting_ffi_core::guard((), || {
        if payload_out.is_null() || payload_len.is_null() {
            return;
        }
        let empty = FailureReport {
            recorded: false,
            blacklisted: false,
            count: 0,
            threshold: 0,
            host: String::new(),
            blacklist: None,
        };
        let report = match (
            handle.as_ref(),
            text(host, host_len),
            text(error, error_len),
        ) {
            (Some(filter), Some(host), Some(error)) => filter.record_failure(host, error, now_ms),
            _ => empty,
        };
        write_payload(encode_report(&report), payload_out, payload_len);
    })
}

#[no_mangle]
pub unsafe extern "C" fn diting_mitm_blacklist(
    handle: *const Filter,
    host: *const u8,
    host_len: usize,
    reason: *const u8,
    reason_len: usize,
    now_ms: i64,
    payload_out: *mut *mut u8,
    payload_len: *mut usize,
) -> u32 {
    diting_ffi_core::guard(0, || {
        if payload_out.is_null() || payload_len.is_null() {
            return 0;
        }
        *payload_out = std::ptr::null_mut();
        *payload_len = 0;
        let (Some(filter), Some(host), Some(reason)) = (
            handle.as_ref(),
            text(host, host_len),
            text(reason, reason_len),
        ) else {
            return 0;
        };
        let Some(added) = filter.blacklist(host, reason, now_ms) else {
            return 0;
        };
        let report = FailureReport {
            recorded: false,
            blacklisted: true,
            count: 0,
            threshold: 0,
            host: added.host.clone(),
            blacklist: Some(added),
        };
        write_payload(encode_report(&report), payload_out, payload_len);
        1
    })
}

#[no_mangle]
pub unsafe extern "C" fn diting_mitm_clear(handle: *const Filter) {
    diting_ffi_core::guard((), || {
        if let Some(filter) = handle.as_ref() {
            filter.clear_blacklist();
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn diting_mitm_remove(
    handle: *const Filter,
    host: *const u8,
    host_len: usize,
) {
    diting_ffi_core::guard((), || {
        let (Some(filter), Some(host)) = (handle.as_ref(), text(host, host_len)) else {
            return;
        };
        filter.remove_from_blacklist(host);
    })
}

#[no_mangle]
pub unsafe extern "C" fn diting_mitm_load_persistent(
    handle: *const Filter,
    path: *const u8,
    path_len: usize,
    now_ms: i64,
) -> u32 {
    diting_ffi_core::guard(0, || {
        let (Some(filter), Some(path)) = (handle.as_ref(), text(path, path_len)) else {
            return 0;
        };
        filter.load_persistent(path, now_ms).min(u32::MAX as usize) as u32
    })
}

#[no_mangle]
pub unsafe extern "C" fn diting_mitm_blacklist_count(handle: *const Filter, now_ms: i64) -> u32 {
    diting_ffi_core::guard(0, || match handle.as_ref() {
        Some(filter) => filter.blacklist_count(now_ms).min(u32::MAX as usize) as u32,
        None => 0,
    })
}

#[cfg(test)]
mod tests;
