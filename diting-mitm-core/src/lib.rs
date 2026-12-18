pub mod ffi;
pub mod filter;
pub mod hosts;
pub mod pattern;
pub mod payload;
pub mod sensitive;

#[cfg(test)]
mod fixture;

pub use ffi::ABI_VERSION;
pub use filter::{
    BlacklistReport, FailureReport, Filter, FilterDiagnostics, FilterStats, HostListUpdate,
    DEFAULT_BLACKLIST_TTL_MS, FAILURE_WINDOW_MS, MAX_BLACKLIST_ENTRIES, MAX_FAILURE_ENTRIES,
    MAX_PERSISTED_BYTES, MAX_PERSISTED_LINES,
};
pub use hosts::{
    glob, HostEntry, HostList, HostListParse, IPV4_ADDRESS, IPV6_ADDRESS, IP_ADDRESS,
    SIMPLE_HOSTNAME,
};
pub use pattern::{match_host_pattern, path_match, BadPattern};
pub use sensitive::{is_ip_address, is_sensitive_host, SENSITIVE_KEYWORDS};
