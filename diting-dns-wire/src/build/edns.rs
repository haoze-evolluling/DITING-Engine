use std::net::IpAddr;

use crate::bridge;
use crate::build::types::{OPTION_COOKIE, OPTION_ECS, OPTION_EDE, OPTION_NSID, OPTION_PADDING};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EcsOption {
    pub family: u16,
    pub source_prefix: u8,
    pub scope_prefix: u8,
    pub address: Vec<u8>,
}

impl EcsOption {
    pub fn new(family: u16, source_prefix: u8, scope_prefix: u8, address: Vec<u8>) -> Self {
        Self {
            family,
            source_prefix,
            scope_prefix,
            address,
        }
    }

    pub fn from_ip(address: IpAddr, source_prefix: u8, scope_prefix: u8) -> Self {
        let (family, octets) = match address {
            IpAddr::V4(address) => (1u8, address.octets().to_vec()),
            IpAddr::V6(address) => (2u8, address.octets().to_vec()),
        };
        bridge::ecs_from_ip(family, &octets, source_prefix, scope_prefix).unwrap_or_else(|| {
            Self::new(u16::from(family), source_prefix, scope_prefix, Vec::new())
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdeOption {
    pub code: u16,
    pub text: String,
}

impl EdeOption {
    pub fn new(code: u16, text: impl Into<String>) -> Self {
        Self {
            code,
            text: text.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EdnsOption {
    Ecs(EcsOption),
    Ede(EdeOption),
    Padding(Vec<u8>),
    Nsid(Vec<u8>),
    Cookie(Vec<u8>),
    Unknown { code: u16, data: Vec<u8> },
}

impl EdnsOption {
    pub fn padding(len: usize) -> Self {
        EdnsOption::Padding(vec![0; len])
    }

    pub fn code(&self) -> u16 {
        match self {
            EdnsOption::Ecs(_) => OPTION_ECS,
            EdnsOption::Ede(_) => OPTION_EDE,
            EdnsOption::Padding(_) => OPTION_PADDING,
            EdnsOption::Nsid(_) => OPTION_NSID,
            EdnsOption::Cookie(_) => OPTION_COOKIE,
            EdnsOption::Unknown { code, .. } => *code,
        }
    }

    pub fn encode(&self, out: &mut Vec<u8>) -> bool {
        let (ok, suffix) = bridge::edns_option_encode(self, out.len());
        if ok {
            out.extend_from_slice(&suffix);
        }
        ok
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptBuilder {
    pub udp_size: u16,
    pub do_bit: bool,
    pub ext_rcode: u8,
    pub version: u8,
    pub z: u16,
    pub options: Vec<EdnsOption>,
}

impl Default for OptBuilder {
    fn default() -> Self {
        Self {
            udp_size: 1232,
            do_bit: false,
            ext_rcode: 0,
            version: 0,
            z: 0,
            options: Vec::new(),
        }
    }
}

impl OptBuilder {
    pub fn new(udp_size: u16) -> Self {
        Self {
            udp_size,
            ..Self::default()
        }
    }

    pub fn with_do_bit(mut self, do_bit: bool) -> Self {
        self.do_bit = do_bit;
        self
    }

    pub fn udp_size(&self) -> u16 {
        self.udp_size
    }

    pub fn do_bit(&self) -> bool {
        self.do_bit
    }

    pub fn ext_rcode(&self) -> u8 {
        self.ext_rcode
    }

    pub fn version(&self) -> u8 {
        self.version
    }

    pub fn z(&self) -> u16 {
        self.z
    }

    pub fn options(&self) -> &[EdnsOption] {
        &self.options
    }

    pub fn push_option(mut self, option: EdnsOption) -> Self {
        self.options.push(option);
        self
    }

    pub fn encode(&self, out: &mut Vec<u8>) -> bool {
        let (ok, suffix) = bridge::opt_encode(self, out.len());
        if ok {
            out.extend_from_slice(&suffix);
        }
        ok
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptInfo {
    pub udp_size: u16,
    pub ext_rcode: u8,
    pub version: u8,
    pub do_bit: bool,
    pub z: u16,
    pub options: Vec<EdnsOption>,
}

pub fn parse_opt(wire: &[u8]) -> Option<OptInfo> {
    bridge::parse_opt(wire)
}

pub fn pad_to_block(message: &mut Vec<u8>, block: usize) -> bool {
    let (changed, updated) = bridge::pad_to_block(message, block);
    *message = updated;
    changed
}

pub fn truncate_udp(message: &mut Vec<u8>, max: usize) -> bool {
    let (changed, updated) = bridge::truncate_udp(message, max);
    *message = updated;
    changed
}
