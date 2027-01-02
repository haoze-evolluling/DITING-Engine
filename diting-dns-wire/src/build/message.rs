use crate::bridge;
use crate::build::edns::OptBuilder;
use crate::build::rdata::RData;
use crate::message::Question;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceRecord {
    pub name: String,
    pub rtype: u16,
    pub class: u16,
    pub ttl: u32,
    pub rdata: RData,
}

impl ResourceRecord {
    pub fn new(name: impl Into<String>, rtype: u16, class: u16, ttl: u32, rdata: RData) -> Self {
        Self {
            name: name.into(),
            rtype,
            class,
            ttl,
            rdata,
        }
    }
}

#[derive(Debug)]
pub struct MessageBuilder {
    handle: u64,
}

impl Clone for MessageBuilder {
    fn clone(&self) -> Self {
        Self {
            handle: bridge::message_builder_clone(self.handle),
        }
    }
}

impl Drop for MessageBuilder {
    fn drop(&mut self) {
        bridge::message_builder_free(self.handle);
        self.handle = 0;
    }
}

impl MessageBuilder {
    pub fn reply_to(query: &[u8]) -> Option<Self> {
        Some(Self {
            handle: bridge::message_builder_reply_to(query)?,
        })
    }

    pub fn query(name: &str, qtype: u16, qclass: u16) -> Self {
        Self {
            handle: bridge::message_builder_query(name, qtype, qclass),
        }
    }

    pub fn set_id(self, id: u16) -> Self {
        bridge::message_builder_set_id(self.handle, id);
        self
    }

    pub fn set_rcode(self, rcode: u8) -> Self {
        bridge::message_builder_set_rcode(self.handle, rcode);
        self
    }

    pub fn set_authoritative(self, authoritative: bool) -> Self {
        bridge::message_builder_set_flag(
            self.handle,
            bridge::OP_MESSAGE_BUILDER_SET_AA,
            authoritative,
        );
        self
    }

    pub fn set_recursion_available(self, available: bool) -> Self {
        bridge::message_builder_set_flag(self.handle, bridge::OP_MESSAGE_BUILDER_SET_RA, available);
        self
    }

    pub fn set_truncated(self, truncated: bool) -> Self {
        bridge::message_builder_set_flag(self.handle, bridge::OP_MESSAGE_BUILDER_SET_TC, truncated);
        self
    }

    pub fn set_recursion_desired(self, desired: bool) -> Self {
        bridge::message_builder_set_flag(self.handle, bridge::OP_MESSAGE_BUILDER_SET_RD, desired);
        self
    }

    pub fn set_authentic_data(self, authentic: bool) -> Self {
        bridge::message_builder_set_flag(self.handle, bridge::OP_MESSAGE_BUILDER_SET_AD, authentic);
        self
    }

    pub fn set_checking_disabled(self, disabled: bool) -> Self {
        bridge::message_builder_set_flag(self.handle, bridge::OP_MESSAGE_BUILDER_SET_CD, disabled);
        self
    }

    pub fn push_answer(self, record: ResourceRecord) -> Self {
        bridge::message_builder_push_record(
            self.handle,
            bridge::OP_MESSAGE_BUILDER_PUSH_ANSWER,
            &record,
        );
        self
    }

    pub fn push_authority(self, record: ResourceRecord) -> Self {
        bridge::message_builder_push_record(
            self.handle,
            bridge::OP_MESSAGE_BUILDER_PUSH_AUTHORITY,
            &record,
        );
        self
    }

    pub fn push_additional(self, record: ResourceRecord) -> Self {
        bridge::message_builder_push_record(
            self.handle,
            bridge::OP_MESSAGE_BUILDER_PUSH_ADDITIONAL,
            &record,
        );
        self
    }

    pub fn with_opt(self, opt: OptBuilder) -> Self {
        bridge::message_builder_with_opt(self.handle, &opt);
        self
    }

    pub fn set_opt(self, opt: OptBuilder) -> Self {
        self.with_opt(opt)
    }

    pub fn clear_opt(self) -> Self {
        bridge::message_builder_clear_opt(self.handle);
        self
    }

    pub fn finish(self) -> Option<Vec<u8>> {
        bridge::message_builder_finish(self.handle)
    }
}

#[allow(dead_code)]
pub(crate) struct MessageSections<'a> {
    pub id: u16,
    pub flags: u16,
    pub questions: &'a [Question],
    pub answers: &'a [ResourceRecord],
    pub authorities: &'a [ResourceRecord],
    pub additionals: &'a [ResourceRecord],
    pub opt: Option<&'a OptBuilder>,
}

#[allow(dead_code)]
pub(crate) fn encode_message(sections: MessageSections<'_>) -> Option<Vec<u8>> {
    bridge::encode_message(
        sections.id,
        sections.flags,
        sections.questions,
        sections.answers,
        sections.authorities,
        sections.additionals,
        sections.opt,
    )
}
