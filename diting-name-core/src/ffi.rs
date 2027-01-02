use diting_cpp_sys::{call_name, Reader, Writer};

const OP_VALID_PARSED_NAME: u32 = 0;
const OP_IS_ECH_PUBLIC_NAME: u32 = 2;
const OP_TO_PUNYCODE_NAME: u32 = 3;
const OP_CLEAN_VALIDATED_NAME: u32 = 4;
const OP_CLEAN_SERVER_NAME: u32 = 5;

fn call_bool(opcode: u32, input: &[u8]) -> bool {
    let Ok(output) = call_name(opcode, input) else {
        return false;
    };
    let mut reader = Reader::new(&output);
    match reader.boolean() {
        Some(value) if reader.at_end() => value,
        _ => false,
    }
}

fn call_optional_text(opcode: u32, value: &[u8]) -> Option<String> {
    let mut writer = Writer::new();
    writer.bytes(value);
    let output = call_name(opcode, &writer.data).ok()?;
    let mut reader = Reader::new(&output);
    let parsed = reader.optional(|reader| reader.text())?;
    if !reader.at_end() {
        return None;
    }
    parsed
}

pub(crate) fn valid_parsed_name(name: &str) -> bool {
    let mut writer = Writer::new();
    writer.text(name);
    call_bool(OP_VALID_PARSED_NAME, &writer.data)
}

pub(crate) fn is_ech_public_name(name: &str) -> bool {
    let mut writer = Writer::new();
    writer.text(name);
    call_bool(OP_IS_ECH_PUBLIC_NAME, &writer.data)
}

pub(crate) fn to_punycode_name(value: &[u8]) -> Option<String> {
    call_optional_text(OP_TO_PUNYCODE_NAME, value)
}

pub(crate) fn clean_validated_name(value: &[u8]) -> Option<String> {
    call_optional_text(OP_CLEAN_VALIDATED_NAME, value)
}

pub(crate) fn clean_server_name(value: &[u8]) -> Option<String> {
    call_optional_text(OP_CLEAN_SERVER_NAME, value)
}
