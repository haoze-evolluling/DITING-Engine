//! Hostname normalization shared by the DNS and TLS/HTTP parsers.
//!
//! Ported from nora-adblock 1.7.0 (GPL-3.0)
//! `rust/packet/src/name.rs`, `rust/packet/src/tls.rs`:
//! - `rust/packet/src/name.rs`: `valid_parsed_name`,
//!   `dns_label_class`, `to_punycode_name`, SNI cleaning
//! - `rust/packet/src/tls.rs`: ECH public-name table
//!
//! Modifications: split out of the sniffer crate so the DNS wire
//! parser can share one normalization; no behavior change.

mod hostname;
mod punycode;

pub use hostname::clean_server_name;
pub use hostname::{clean_validated_name, dns_label_class, valid_parsed_name};
pub use punycode::to_punycode_name;

/// Outer public names known to front ECH deployments. DNS `ech=`
/// SvcParams and TLS SNI both surface these instead of the real
/// name; a rule list that contains one would otherwise block a
/// whole fleet, so judges skip them.
pub const ECH_PUBLIC_NAMES: &[&str] = &["cloudflare-ech.com"];

/// Whether `name` is a known ECH outer name or a subdomain of one.
/// Case- and trailing-dot-insensitive; suffix impostors such as
/// `cloudflare-ech.com.evil.com` do not match.
pub fn is_ech_public_name(name: &str) -> bool {
    let name = name.trim_end_matches('.');
    ECH_PUBLIC_NAMES.iter().any(|&public| {
        name.eq_ignore_ascii_case(public)
            || (name.len() > public.len()
                && name.as_bytes()[name.len() - public.len() - 1] == b'.'
                && name[name.len() - public.len()..].eq_ignore_ascii_case(public))
    })
}

#[cfg(test)]
mod tests;
