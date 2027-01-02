use std::net::{Ipv4Addr, Ipv6Addr};

use crate::bridge;
use crate::build::name::NameWriter;
use crate::build::types::{
    SVCB_KEY_ALPN, SVCB_KEY_DOHPATH, SVCB_KEY_IPV4HINT, SVCB_KEY_IPV6HINT,
    SVCB_KEY_NO_DEFAULT_ALPN, SVCB_KEY_PORT, TYPE_A, TYPE_AAAA, TYPE_CAA, TYPE_CNAME, TYPE_HINFO,
    TYPE_HTTPS, TYPE_MX, TYPE_NAPTR, TYPE_NS, TYPE_PTR, TYPE_SOA, TYPE_SRV, TYPE_SVCB, TYPE_TXT,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RData {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Cname(String),
    Ptr(String),
    Ns(String),
    Soa {
        mname: String,
        rname: String,
        serial: u32,
        refresh: u32,
        retry: u32,
        expire: u32,
        minimum: u32,
    },
    Mx {
        preference: u16,
        exchange: String,
    },
    Txt(Vec<Vec<u8>>),
    Srv {
        priority: u16,
        weight: u16,
        port: u16,
        target: String,
    },
    Https(SvcbRData),
    Svcb(SvcbRData),
    Hinfo {
        cpu: String,
        os: String,
    },
    Caa {
        flags: u8,
        tag: String,
        value: Vec<u8>,
    },
    Naptr {
        order: u16,
        preference: u16,
        flags: String,
        services: String,
        regexp: String,
        replacement: String,
    },
    Raw(Vec<u8>),
}

impl RData {
    pub fn txt<T: AsRef<[u8]>>(values: impl IntoIterator<Item = T>) -> Self {
        RData::Txt(
            values
                .into_iter()
                .map(|value| value.as_ref().to_vec())
                .collect(),
        )
    }

    pub fn rtype(&self) -> Option<u16> {
        Some(match self {
            RData::A(_) => TYPE_A,
            RData::Aaaa(_) => TYPE_AAAA,
            RData::Cname(_) => TYPE_CNAME,
            RData::Ptr(_) => TYPE_PTR,
            RData::Ns(_) => TYPE_NS,
            RData::Soa { .. } => TYPE_SOA,
            RData::Mx { .. } => TYPE_MX,
            RData::Txt(_) => TYPE_TXT,
            RData::Srv { .. } => TYPE_SRV,
            RData::Https(_) => TYPE_HTTPS,
            RData::Svcb(_) => TYPE_SVCB,
            RData::Hinfo { .. } => TYPE_HINFO,
            RData::Caa { .. } => TYPE_CAA,
            RData::Naptr { .. } => TYPE_NAPTR,
            RData::Raw(_) => return None,
        })
    }

    pub fn encode(&self, names: &mut NameWriter, out: &mut Vec<u8>) -> bool {
        let (ok, suffix) = bridge::rdata_encode(self, names.handle, out.len());
        out.extend_from_slice(&suffix);
        ok
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SvcbRData {
    pub priority: u16,
    pub target: String,
    pub params: Vec<SvcParam>,
}

impl SvcbRData {
    pub fn new(priority: u16, target: impl Into<String>) -> Self {
        Self {
            priority,
            target: target.into(),
            params: Vec::new(),
        }
    }

    pub fn push(mut self, param: SvcParam) -> Self {
        self.params.push(param);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SvcParam {
    pub key: u16,
    pub value: Vec<u8>,
}

impl SvcParam {
    pub fn new(key: u16, value: Vec<u8>) -> Self {
        Self { key, value }
    }

    pub fn alpn(protocols: &[&str]) -> Result<Self, String> {
        bridge::svc_param_alpn(protocols).map_err(|length| {
            format!("ALPN protocol identifier must be 1..=255 bytes, got {length}")
        })
    }

    pub fn no_default_alpn() -> Self {
        Self::new(SVCB_KEY_NO_DEFAULT_ALPN, Vec::new())
    }

    pub fn port(port: u16) -> Self {
        Self::new(SVCB_KEY_PORT, port.to_be_bytes().to_vec())
    }

    pub fn ipv4hint(addresses: &[Ipv4Addr]) -> Self {
        let mut value = Vec::with_capacity(addresses.len() * 4);
        for address in addresses {
            value.extend_from_slice(&address.octets());
        }
        Self::new(SVCB_KEY_IPV4HINT, value)
    }

    pub fn ipv6hint(addresses: &[Ipv6Addr]) -> Self {
        let mut value = Vec::with_capacity(addresses.len() * 16);
        for address in addresses {
            value.extend_from_slice(&address.octets());
        }
        Self::new(SVCB_KEY_IPV6HINT, value)
    }

    pub fn dohpath(path: &str) -> Self {
        Self::new(SVCB_KEY_DOHPATH, path.as_bytes().to_vec())
    }
}

#[allow(dead_code)]
const _ALPN_KEY: u16 = SVCB_KEY_ALPN;
