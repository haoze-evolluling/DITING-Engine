use std::net::IpAddr;

use crate::bridge;
use crate::build::edns::{EdnsOption, OptBuilder};
use crate::build::message::ResourceRecord;
use crate::message::Question;

const DEFAULT_UDP_SIZE: u16 = 1232;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMessage {
    pub id: u16,
    pub flags: u16,
    pub questions: Vec<Question>,
    pub answers: Vec<ResourceRecord>,
    pub authorities: Vec<ResourceRecord>,
    pub additionals: Vec<ResourceRecord>,
    pub opt: Option<OptBuilder>,
}

impl ParsedMessage {
    pub fn parse(wire: &[u8]) -> Option<Self> {
        bridge::parsed_message_parse(wire)
    }

    pub fn to_wire(&self) -> Option<Vec<u8>> {
        bridge::parsed_message_to_wire(self)
    }

    pub fn rcode(&self) -> u8 {
        let low = (self.flags & 0x000f) as u8;
        match &self.opt {
            Some(opt) => (opt.ext_rcode << 4) | low,
            None => low,
        }
    }

    pub fn set_rcode(&mut self, rcode: u8) {
        if rcode <= 0x0f {
            self.flags = (self.flags & !0x000f) | u16::from(rcode);
            if let Some(opt) = &mut self.opt {
                opt.ext_rcode = 0;
            }
        } else {
            self.flags &= !0x000f;
            let extended = rcode >> 4;
            self.opt
                .get_or_insert_with(|| OptBuilder::new(DEFAULT_UDP_SIZE))
                .ext_rcode = extended;
        }
    }

    pub fn is_response(&self) -> bool {
        self.flags & 0x8000 != 0
    }

    pub fn question(&self) -> Option<&Question> {
        self.questions.first()
    }

    pub fn answer_addrs(&self) -> Vec<IpAddr> {
        self.answers
            .iter()
            .filter_map(|record| match &record.rdata {
                crate::build::RData::A(address) => Some(IpAddr::V4(*address)),
                crate::build::RData::Aaaa(address) => Some(IpAddr::V6(*address)),
                _ => None,
            })
            .collect()
    }

    pub fn answer_cnames(&self) -> Vec<String> {
        self.answers
            .iter()
            .filter_map(|record| match &record.rdata {
                crate::build::RData::Cname(target) => Some(target.clone()),
                _ => None,
            })
            .collect()
    }

    pub fn strip_ipv6_hints(&mut self) -> bool {
        let mut changed = false;
        for record in self
            .answers
            .iter_mut()
            .chain(self.authorities.iter_mut())
            .chain(self.additionals.iter_mut())
        {
            match &mut record.rdata {
                crate::build::RData::Https(svcb) | crate::build::RData::Svcb(svcb) => {
                    let before = svcb.params.len();
                    svcb.params.retain(|param| param.key != 6);
                    changed |= svcb.params.len() != before;
                }
                _ => {}
            }
        }
        changed
    }

    pub fn take_opt(&mut self) -> Option<OptBuilder> {
        self.opt.take()
    }

    pub fn opt_options(&self) -> &[EdnsOption] {
        match &self.opt {
            Some(opt) => &opt.options,
            None => &[],
        }
    }

    pub fn push_opt_option(&mut self, option: EdnsOption) {
        self.opt
            .get_or_insert_with(|| OptBuilder::new(DEFAULT_UDP_SIZE))
            .options
            .push(option);
    }

    pub fn remove_opt_option(&mut self, code: u16) -> bool {
        let Some(opt) = &mut self.opt else {
            return false;
        };
        let before = opt.options.len();
        opt.options.retain(|option| option.code() != code);
        opt.options.len() != before
    }

    pub fn truncate_to(&mut self, max: usize) -> bool {
        match bridge::parsed_message_truncate_to(self, max) {
            Some((changed, updated)) => {
                *self = updated;
                changed
            }
            None => false,
        }
    }
}
