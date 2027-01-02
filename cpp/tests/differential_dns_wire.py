#!/usr/bin/env python3
"""Differential harness for diting-dns-wire.

Compares cpp/kernels/dns_wire against the Rust reference crate through a
temporary oracle cdylib built under ~/.capy/work/dns_oracle (same symbols on
both sides; the C++ shim wraps the C++ API with identical serialization).
"""

from __future__ import annotations

import ctypes
import random
import struct
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ORACLE_DIR = Path(os.environ.get("DITING_ORACLE_DIR", str(Path.home() / ".capy" / "work" / "dns_oracle")))
RUST_LIB = ORACLE_DIR / "target" / "release" / "dns_oracle.dll"
CPP_LIB = ORACLE_DIR / "dns_oracle_cpp.dll"

U8 = ctypes.c_uint8
U16 = ctypes.c_uint16
U32 = ctypes.c_uint32
USIZE = ctypes.c_size_t
PTR = ctypes.c_void_p
OUT_PTR = ctypes.POINTER(ctypes.c_size_t)

SIGNATURES: dict[str, list] = {
    "read_name": [PTR, USIZE, USIZE, USIZE],
    "unpack_name": [PTR, USIZE, USIZE, USIZE],
    "skip_name": [PTR, USIZE, USIZE, USIZE],
    "scan_name_wire": [PTR, USIZE, USIZE],
    "pack_name": [PTR, USIZE],
    "parse_header": [PTR, USIZE],
    "parse_question": [PTR, USIZE, USIZE, U8],
    "parse_answer_records": [PTR, USIZE],
    "parse_response": [PTR, USIZE],
    "patch_response": [PTR, USIZE, PTR, USIZE, U16, U32],
    "format_ip": [PTR, USIZE],
    "response_chain": [PTR, USIZE],
    "ech_public_names": [PTR, USIZE],
    "question_key": [PTR, USIZE],
    "write_question_key": [PTR, USIZE, USIZE],
    "parse_opt": [PTR, USIZE],
    "pad_to_block": [PTR, USIZE, USIZE],
    "truncate_udp": [PTR, USIZE, USIZE],
    "parse_rdata": [PTR, USIZE, USIZE, USIZE, U16],
    "decode_svc_params": [PTR, USIZE],
    "parsed_message": [PTR, USIZE],
}


class Oracle:
    def __init__(self, path: Path) -> None:
        self.lib = ctypes.CDLL(str(path))
        self.fns = {}
        for name, prefix_types in SIGNATURES.items():
            fn = getattr(self.lib, "oracle_dns_" + name)
            fn.restype = ctypes.c_uint32
            fn.argtypes = prefix_types + [PTR, USIZE, OUT_PTR]
            self.fns[name] = fn

    def call(self, name: str, prefix: list):
        fn = self.fns[name]
        out_len = ctypes.c_size_t(0)
        status = fn(*prefix, None, 0, ctypes.byref(out_len))
        if status != 3:
            return status, b""
        buf = ctypes.create_string_buffer(out_len.value)
        out_len2 = ctypes.c_size_t(0)
        status = fn(*prefix, buf, out_len.value, ctypes.byref(out_len2))
        if status != 0:
            return status, b""
        return 0, buf.raw[: out_len2.value]

    def call_bytes(self, name: str, data: bytes, extra: list | None = None):
        extra = extra or []
        buf = ctypes.create_string_buffer(data, len(data)) if data else None
        return self.call(name, [buf, len(data), *extra])


def enc_name(name: str) -> bytes:
    if name == ".":
        return b"\x00"
    out = bytearray()
    for label in name.rstrip(".").split("."):
        raw = label.encode("utf-8")
        out.append(len(raw))
        out += raw
    out.append(0)
    return bytes(out)


def enc_question(name: str, qtype: int = 1, qclass: int = 1) -> bytes:
    return enc_name(name) + struct.pack(">HH", qtype, qclass)


def header(qid: int, flags: int, qd: int, an: int, ns: int, ar: int) -> bytes:
    return struct.pack(">HHHHHH", qid, flags, qd, an, ns, ar)


def rr(owner: str | bytes, rtype: int, rdata: bytes, ttl: int = 60, cls: int = 1) -> bytes:
    owner_wire = enc_name(owner) if isinstance(owner, str) else owner
    return owner_wire + struct.pack(">HHIH", rtype, cls, ttl, len(rdata)) + rdata


def svc_params(*params: tuple[int, bytes]) -> bytes:
    out = bytearray()
    for key, value in params:
        out += struct.pack(">HH", key, len(value)) + value
    return bytes(out)


def ecs_option(family: int, source: int, scope: int, address: bytes) -> bytes:
    return struct.pack(">HBB", family, source, scope) + address


def edns_option(code: int, data: bytes) -> bytes:
    return struct.pack(">HH", code, len(data)) + data


def opt_record(options: bytes, udp: int = 1232, ttl: int = 0) -> bytes:
    return b"\x00" + struct.pack(">HHIH", 41, udp, ttl, len(options)) + options


def message(
    qid: int = 0x1234,
    flags: int = 0x8180,
    questions: list[bytes] | None = None,
    answers: list[bytes] | None = None,
    authorities: list[bytes] | None = None,
    additionals: list[bytes] | None = None,
) -> bytes:
    questions = questions or []
    answers = answers or []
    authorities = authorities or []
    additionals = additionals or []
    out = header(qid, flags, len(questions), len(answers), len(authorities), len(additionals))
    for item in questions + answers + authorities + additionals:
        out += item
    return out


def build_messages() -> list[bytes]:
    messages: list[bytes] = []
    q = enc_question("www.example.com")
    q_aaaa = enc_question("www.example.com", 28, 1)
    a_1 = rr("www.example.com", 1, bytes([1, 2, 3, 4]))
    a_2 = rr("www.example.com", 1, bytes([5, 6, 7, 8]))
    aaaa = rr("www.example.com", 28, bytes(15) + b"\x01")
    cname = rr("www.example.com", 5, enc_name("edge.example.net"))
    messages.append(message(questions=[q], answers=[a_1]))
    messages.append(message(questions=[q], answers=[a_1, a_2]))
    messages.append(message(questions=[q_aaaa], answers=[aaaa]))
    messages.append(message(questions=[q], answers=[cname, rr("edge.example.net", 1, bytes([203, 0, 113, 7]))]))
    messages.append(message(questions=[q], answers=[a_1], additionals=[opt_record(b"")]))
    messages.append(
        message(
            questions=[q],
            answers=[a_1],
            additionals=[
                opt_record(
                    edns_option(8, ecs_option(1, 24, 0, bytes([192, 0, 2])))
                    + edns_option(15, struct.pack(">H", 15) + b"blocked by policy")
                    + edns_option(12, bytes(7))
                    + edns_option(3, b"server-1")
                    + edns_option(10, bytes([7]) * 16)
                    + edns_option(65001, b"\xaa\xbb"),
                    udp=1400,
                    ttl=(1 << 24) | (0 << 16) | 0x8000 | 0x0123,
                )
            ],
        )
    )
    messages.append(message(flags=0x8380, questions=[q]))  # NXDOMAIN, no answers
    soa_rdata = enc_name("ns1.example.com") + enc_name("hostmaster.example.com") + struct.pack(">IIIII", 1, 2, 3, 4, 300)
    messages.append(message(flags=0x8380, questions=[q], authorities=[rr("example.com", 6, soa_rdata, ttl=900)]))
    messages.append(message(flags=0x8180, questions=[q], authorities=[rr("example.com", 6, soa_rdata, ttl=900)]))
    messages.append(message(flags=0x8180, questions=[q], answers=[a_1], authorities=[rr("example.com", 6, soa_rdata)]))
    # SOA variants with remaining lengths 0/4/8/12/16/20/odd
    for extra in (b"", b"\x00" * 4, b"\x00" * 8, b"\x00" * 12, b"\x00" * 16, struct.pack(">IIIII", 0, 0, 0, 0, 77)):
        soa_short = enc_name("ns.example") + (enc_name("host.example") if extra else b"") + extra
        messages.append(message(flags=0x8380, questions=[q], authorities=[rr("example.com", 6, soa_short)]))
    # DNAME + chain rewriting
    dname = rr("example.com", 39, enc_name("c.net"))
    messages.append(message(questions=[enc_question("a.b.example.com")], answers=[dname, rr("a.c.net", 1, bytes([9, 9, 9, 9]))]))
    # SVCB/HTTPS with hints and ech
    svcb = rr("www.example.com", 64, struct.pack(">H", 1) + enc_name("alt.example.net") + svc_params(
        (1, b"\x02h2\x02h3"),
        (3, struct.pack(">H", 443)),
        (4, bytes([1, 2, 3, 4])),
        (6, bytes(15) + b"\x01"),
    ))
    messages.append(message(questions=[q], answers=[svcb]))
    https = rr("www.example.com", 65, struct.pack(">H", 1) + enc_name(".") + svc_params((4, bytes([10, 0, 0, 1]))))
    messages.append(message(questions=[q], answers=[https]))
    # ECH config list: version fe0d, length, config with public_name
    public_name = b"hidden.example"
    config = bytes([1]) + struct.pack(">H", 0x0020) + struct.pack(">H", 2) + b"\xaa\xbb" + struct.pack(">H", 2) + b"\xcc\xdd" + bytes([16, len(public_name)]) + public_name + struct.pack(">H", 0)
    ech_list = struct.pack(">H", 4 + len(config)) + struct.pack(">HH", 0xfe0d, len(config)) + config
    ech_https = rr("www.example.com", 65, struct.pack(">H", 1) + enc_name(".") + svc_params((5, ech_list)))
    messages.append(message(questions=[q], answers=[ech_https]))
    # ECH with known public name (dropped from targets)
    known = b"cloudflare-ech.com"
    config_known = bytes([1]) + struct.pack(">H", 0x0020) + struct.pack(">H", 0) + struct.pack(">H", 0) + bytes([16, len(known)]) + known + struct.pack(">H", 0)
    ech_known = struct.pack(">H", 4 + len(config_known)) + struct.pack(">HH", 0xfe0d, len(config_known)) + config_known
    messages.append(message(questions=[q], answers=[rr("www.example.com", 65, struct.pack(">H", 1) + enc_name(".") + svc_params((5, ech_known)))]))
    # Various record types in answers
    messages.append(message(questions=[q], answers=[
        rr("www.example.com", 2, enc_name("ns.example.com")),
        rr("www.example.com", 12, enc_name("ptr.example.com")),
        rr("www.example.com", 15, struct.pack(">H", 10) + enc_name("mail.example.com")),
        rr("www.example.com", 16, b"\x05hello\x05world"),
        rr("www.example.com", 33, struct.pack(">HHH", 1, 2, 443) + enc_name("target.example.com")),
        rr("www.example.com", 13, b"\x03x86\x05linux"),
        rr("www.example.com", 257, b"\x00\x05issueletsencrypt.org"),
        rr("www.example.com", 35, struct.pack(">HH", 100, 10) + b"\x01S" + b"\x07SIP+D2U" + b"\x00" + enc_name("sip.example.com")),
        rr("www.example.com", 999, b"\xde\xad"),
        rr("www.example.com", 16, b""),
        rr("www.example.com", 1, b""),
    ]))
    # Pipelined/multiple questions
    messages.append(message(questions=[q, enc_question("second.example", 28, 1)], answers=[a_1]))
    messages.append(message(questions=[enc_question("a.example"), enc_question("b.example"), enc_question("c.example")]))
    # Truncated flag and loopback/unspecified blocking
    messages.append(message(flags=0x8380, questions=[q], answers=[rr("www.example.com", 1, bytes([0, 0, 0, 0]))]))
    messages.append(message(flags=0x8380, questions=[q], answers=[rr("www.example.com", 1, bytes([127, 0, 0, 1]))]))
    messages.append(message(flags=0x8380, questions=[q], answers=[rr("www.example.com", 1, bytes([0, 0, 0, 0])), rr("www.example.com", 1, bytes([1, 2, 3, 4]))]))
    messages.append(message(flags=0x8380, questions=[q], answers=[rr("www.example.com", 28, bytes(16))]))
    messages.append(message(flags=0x8380, questions=[q], answers=[rr("www.example.com", 28, bytes(15) + b"\x01")]))
    messages.append(message(flags=0x8380, questions=[q], answers=[rr("www.example.com", 28, bytes(10) + b"\xff\xff" + bytes([1, 2, 3, 4]))]))
    # Compression pointers in owner names
    msg = bytearray(message(questions=[q]))
    # answer owner pointer to offset 12, then rdata A
    msg += b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes([9, 8, 7, 6])
    messages.append(bytes(msg))
    # Unknown RR type with rdlength 0
    messages.append(message(questions=[q], answers=[rr("www.example.com", 99, b"")]))
    return messages


def build_name_wires() -> list[bytes]:
    wires: list[bytes] = [
        b"",
        b"\x00",
        enc_name("www.example.com"),
        enc_name("WWW.Example.COM"),
        enc_name("bücher.example"),
        enc_name("例子.测试"),
        b"\x03*.a\x07example\x00",
        b"\x03a..b\x07example\x00",
        b"\x03a.b\x07example\x00",
        b"\x05a b c\x00",
        b"\x05a\\b@\x00",
        b"\x03\x01\x02\x03\x00",
        b"\x03\xff\xfe\x80\x00",
        b"\x40" + bytes(64) + b"\x00",
        b"\x3f" + b"a" * 63 + b"\x00",
        b"\x3f" + b"a" * 63 + b"\x3f" + b"b" * 63 + b"\x00",
        b"\x3f" + b"a" * 63 + b"\x3f" + b"b" * 63 + b"\x3f" + b"c" * 63 + b"\x00",
        b"\x3f" + b"a" * 63 + b"\x3f" + b"b" * 63 + b"\x3f" + b"c" * 63 + b"\x3f" + b"d" * 63 + b"\x00",
        b"\x80\x00",
        b"\x40\x00",
        b"\x05abc",
        b"\x03abc\xc0\x00",  # self/back pointer
        b"\x03abc\xc0\xff",
        b"\x03abc\xc0",
        b"\x03abc\x07example\x00" + b"\x03www\xc0\x00",
        b"\x03www\xc0\x00",
        b"\xc0\x00",
        b"\x00\x00",
        b"\x03www\x07example\x03com\x00",
        b"\x03www\x07example\x03com\x00\x03www\x07example\x03com\x00",
        b"\x03www\x07example\x03com\x00" + b"\xc0\x00",
        b"\x03www\x07example\x03com\x00" + b"\xc0\x0c",
        b"\x03www\x07example\x03com\x00" + b"\xc0\x10",
        b"\x03www\x07example\x03com\x00" + b"\xc0\x17",
        b"\x03www\x07example\x03com\x00" + b"\xc0\x18",
        b"\x03www\x07example\x03com\x00" + b"\xc0\x15",
        b"\x03www\x07example\x03com\x00" + b"\xc0\x16",
        b"\x03www\x07example\x03com\x00" + b"\xc0\x1f",
        b"\x03www\x07example\x03com\x00" + b"\xc0\x3f",
        b"\x03www\x07example\x03com\x00" + b"\xc0\x40",
        b"\x03www\x07example\x03com\x00" + b"\xc0\x80",
        b"\x03www\x07example\x03com\x00" + b"\xc0\xbf",
        b"\x03www\x07example\x03com\x00" + b"\xc0\xc0",
        b"\x03www\x07example\x03com\x00" + b"\xc0\x41",
        b"\x03www\x07example\x03com\x00" + b"\xc0\x11",
        # 127 labels (max accepted) and 128 labels
        b"".join(b"\x01a" for _ in range(127)) + b"\x00",
        b"".join(b"\x01a" for _ in range(128)) + b"\x00",
        # pointer chain of 9 jumps (max 8 accepted) and 8 jumps
        b"\x00" + b"\xc0\x00" * 9,
        b"\x00" + b"\xc0\x00" * 8,
    ]
    # Chain of pointers where each points back further.
    chain = bytearray(b"\x03end\x00")
    offsets = [0]
    for _ in range(12):
        offsets.append(len(chain))
        chain += b"\x01x\xc0" + bytes([offsets[-2]])
    wires.append(bytes(chain))
    wires.append(bytes(chain)[: len(chain) - 2])
    # Escaped display bytes
    for raw in (b".", b" ", b"'", b"@", b";", b"(", b")", b'"', b"\\", b"\x00", b"\x1f", b"\x7f", b"\xff"):
        wires.append(b"\x01" + raw + b"\x00")
    # Long joined names around 253/254/768
    long_labels = b"\x3f" + b"a" * 63
    wires.append(long_labels * 4 + b"\x00")
    wires.append((b"\x01a" * 254) + b"\x00")
    wires.append((b"\x01a" * 255) + b"\x00")
    wires.append((b"\x04aaaa" * 153) + b"\x00")
    wires.append((b"\x04aaaa" * 154) + b"\x00")
    # Non-ASCII labels that punycode rejects (invalid UTF-8)
    wires.append(b"\x03\xff\xfe\x80\x00")
    wires.append(b"\x07" + "bücher".encode() + b"\x00")
    wires.append(b"\x07" + "bücher".encode() + b"\x07example\x00")
    return wires


def build_pack_names() -> list[str]:
    names = [
        ".", "", "example.test.", "example.test", "WWW.Example.COM.", "bücher.example.",
        "例え.テスト.", "a\\.b.example.", "a\\046b.example.", "a\\255b.example.", "a\\256b.example.",
        "a\\300.example.", "trailing\\", ".leading.", "double..dot.", "a" * 63 + ".com",
        "a" * 64 + ".com", ("a" * 63 + ".") * 3 + "a" * 61, ("a" * 63 + ".") * 3 + "a" * 62,
        "a b.example.", "*.ads.example.", "\\000.example.", "\\097.example.", "\\999.example.",
        "\\12.example.", "\\1.example.", "a\\.b.example", "a..b", "a.",
        "x" * 63 + "." + "y" * 63 + "." + "z" * 63 + "." + "w" * 61,
        "x" * 63 + "." + "y" * 63 + "." + "z" * 63 + "." + "w" * 62,
        "\u00e9.example.", "😀.example.", "a\\\\.b.", "a\\\\\\.b.",
    ]
    return names


def build_rdata_cases() -> list[tuple[int, bytes]]:
    cases: list[tuple[int, bytes]] = [
        (1, bytes([192, 0, 2, 1])),
        (1, bytes([1, 2, 3])),
        (1, bytes([1, 2, 3, 4, 5])),
        (28, bytes(15) + b"\x01"),
        (28, bytes(16)),
        (28, bytes(17)),
        (5, enc_name("target.example")),
        (5, enc_name("target.example") + b"\x00"),
        (5, b"\xc0\x00"),
        (12, enc_name("ptr.example")),
        (2, enc_name("ns.example")),
        (6, enc_name("ns1.test") + enc_name("hostmaster.invalid") + struct.pack(">IIIII", 1, 2, 3, 4, 5)),
        (6, enc_name("ns1.test") + enc_name("hostmaster.invalid") + struct.pack(">IIII", 1, 2, 3, 4)),
        (6, enc_name("ns1.test") + enc_name("hostmaster.invalid")),
        (6, enc_name("ns1.test") + enc_name("hostmaster.invalid") + b"\x00" * 20),
        (6, enc_name("ns1.test") + enc_name("hostmaster.invalid") + b"\x00" * 21),
        (6, enc_name("ns1.test")),
        (6, b""),
        (15, struct.pack(">H", 10) + enc_name("mail.example")),
        (15, struct.pack(">H", 10)),
        (15, struct.pack(">H", 10) + enc_name("mail.example") + b"\x00"),
        (16, b""),
        (16, b"\x05hello\x05world"),
        (16, b"\x05hello\x04worl"),
        (16, b"\x00\x00"),
        (33, struct.pack(">HHH", 1, 2, 443) + enc_name("target.example")),
        (33, struct.pack(">HHH", 1, 2, 443)),
        (33, struct.pack(">HHH", 1, 2, 443) + enc_name("target.example") + b"\x00"),
        (13, b"\x03x86\x05linux"),
        (13, b"\x03x86"),
        (13, b"\x03x86\x05linu"),
        (13, b"\x03\xff\xfe\x80\x05linux"),
        (257, b"\x00\x05issueletsencrypt.org"),
        (257, b"\x00\x00"),
        (257, b"\x00\x01issue"),
        (257, b"\x00\x05is-sue"),
        (257, b"\x00\x05is_sue"),
        (257, b"\x00"),
        (35, struct.pack(">HH", 100, 10) + b"\x01S" + b"\x07SIP+D2U" + b"\x00" + enc_name("sip.example")),
        (35, struct.pack(">HH", 100, 10) + b"\x01S" + b"\x07SIP+D2U" + b"\x00" + enc_name("sip.example") + b"\x00"),
        (35, struct.pack(">HH", 100, 10)),
        (35, struct.pack(">HH", 100, 10) + b"\x01\xff" + b"\x00\x00" + enc_name("sip.example")),
        (64, struct.pack(">H", 1) + enc_name("svc.example") + svc_params((1, b"\x02h2"), (3, struct.pack(">H", 443)))),
        (64, struct.pack(">H", 1) + enc_name("svc.example") + svc_params((3, struct.pack(">H", 443)), (1, b"\x02h2"))),
        (64, struct.pack(">H", 1) + b"\xc0\x00"),
        (64, struct.pack(">H", 1) + enc_name("svc.example") + svc_params((1, b""))),
        (64, b"\x00\x01"),
        (64, b""),
        (65, struct.pack(">H", 1) + enc_name(".") + svc_params((4, bytes([1, 2, 3, 4])), (6, bytes(15) + b"\x01"))),
        (99, b"\xde\xad\xbe\xef"),
        (99, b""),
        (0, b"\x01\x02"),
        (65535, b""),
    ]
    return cases


def build_svc_param_cases() -> list[bytes]:
    cases = [
        b"",
        svc_params((1, b"\x02h2")),
        svc_params((1, b"\x02h2"), (3, struct.pack(">H", 443))),
        svc_params((3, struct.pack(">H", 443)), (1, b"\x02h2")),
        svc_params((3, struct.pack(">H", 443)), (3, struct.pack(">H", 443))),
        svc_params((0, b"")),
        svc_params((65535, b"x")),
        svc_params((1, b"")) + b"\x00",
        b"\x00\x01\x00\x05abc",
        b"\x00\x01\x00",
        b"\x00\x01\x00\x00",
        bytes(range(40)),
    ]
    return cases


def build_ech_cases() -> list[bytes]:
    def config(public_name: bytes, version: int = 0xfe0d, key_len: int = 2, cipher_len: int = 2) -> bytes:
        return (
            bytes([1])
            + struct.pack(">H", 0x0020)
            + struct.pack(">H", key_len)
            + bytes(key_len)
            + struct.pack(">H", cipher_len)
            + bytes(cipher_len)
            + bytes([16, len(public_name)])
            + public_name
            + struct.pack(">H", 0)
        )

    def ech_list(*entries: tuple[int, bytes]) -> bytes:
        body = b"".join(struct.pack(">HH", version, len(cfg)) + cfg for version, cfg in entries)
        return struct.pack(">H", len(body)) + body

    cases = [
        b"",
        b"\x00",
        b"\x00\x00",
        b"\x00\x04\xfe\x0d\x00\x00",
        ech_list((0xfe0d, config(b"hidden.example"))),
        ech_list((0xfe0c, config(b"b\xc3\xbccher.example"))),
        ech_list((0xfe01, config(b"Cloudflare-ECH.com"))),
        ech_list((0xfe0e, config(b"wrong-version.example"))),
        ech_list((0xfe0d, config(b"a.example")), (0xfe0d, config(b"a.example"))),
        ech_list((0xfe0d, config(b"a.example")), (0xfe0d, config(b"b.example")), (0xfe0d, config(b"c.example")), (0xfe0d, config(b"d.example")), (0xfe0d, config(b"e.example"))),
        ech_list((0xfe0d, config(b""))),
        ech_list((0xfe0d, config(b"bad name.example"))),
        ech_list((0xfe0d, config(b"ok.example")))[:-3],
        ech_list((0xfe0d, config(b"ok.example")))[:5],
    ]
    return cases


def build_ip_cases() -> list[bytes]:
    v4 = [bytes([0, 0, 0, 0]), bytes([127, 0, 0, 1]), bytes([1, 2, 3, 4]), bytes([255, 255, 255, 255])]
    v6 = [
        bytes(16),
        bytes(15) + b"\x01",
        bytes(10) + b"\xff\xff" + bytes([1, 2, 3, 4]),
        bytes(10) + b"\xff\xff" + bytes([0, 0, 0, 0]),
        bytes(12) + bytes([1, 2, 3, 4]),
        bytes([0xfe, 0x80]) + bytes(13) + b"\x01",
        bytes([0x20, 0x01, 0x0d, 0xb8]) + bytes(11) + b"\x01",
        bytes([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01]),
        bytes([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x00]),
        bytes([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0, 0]),
        bytes([0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        bytes([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        bytes([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0]),
        bytes([0xab, 0xcd] * 8),
        bytes([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff]),
    ]
    rng = random.Random(42)
    for _ in range(100):
        v6.append(bytes(rng.randint(0, 255) for _ in range(16)))
    for _ in range(40):
        # Sparse patterns with zero runs to exercise compression.
        parts = [rng.choice([b"\x00\x00", b"\x00\x01", b"\x12\x34", b"\xff\xff"]) for _ in range(8)]
        v6.append(b"".join(parts))
    return v4 + v6


def build_key_queries() -> list[bytes]:
    queries: list[bytes] = [
        message(flags=0x0100, questions=[enc_question("WWW.Example.COM", 1, 1)]),
        message(flags=0x0100, questions=[enc_question("example.test", 28, 1)]),
        message(flags=0x0100, questions=[enc_question("a.b.c.d.e.f", 16, 255)]),
        message(flags=0x0100, questions=[enc_question("bücher.example", 1, 1)]),
        message(flags=0x0100, questions=[]),
        message(flags=0x0100, questions=[enc_question("a.example"), enc_question("b.example")]),
        message(flags=0x0100, questions=[enc_question("a.example")])[:-1],
        message(flags=0x0100, questions=[enc_question("a.example")]) + b"\x00",
        b"",
        b"\x00" * 11,
        b"\x00" * 12,
    ]
    # Pointer loop and pointer to valid name
    base = message(flags=0x0100, questions=[enc_question("example.test", 1, 1)])
    queries.append(base)
    loop = bytearray(base[:12])
    loop += b"\xc0\x0c" + struct.pack(">HH", 1, 1)
    queries.append(bytes(loop))
    back = bytearray(base)
    back += b"\xc0\x0c"
    queries.append(bytes(back))
    # Long names
    long_name = ".".join(["a" * 63] * 3 + ["a" * 57])
    queries.append(message(flags=0x0100, questions=[enc_question(long_name, 1, 1)]))
    # Pointer chain
    chain = bytearray(base[:12])
    chain += b"\x01x\xc0\x0c" + struct.pack(">HH", 1, 1)
    queries.append(bytes(chain))
    return queries


def main() -> int:
    if not RUST_LIB.exists() or not CPP_LIB.exists():
        raise SystemExit(f"missing oracle DLLs: {RUST_LIB} / {CPP_LIB}")
    rust = Oracle(RUST_LIB)
    cpp = Oracle(CPP_LIB)
    failures: list[str] = []
    total = 0

    def check(label: str, left, right) -> None:
        nonlocal total
        total += 1
        if left != right:
            failures.append(f"{label}\n  rust: {left[:200]!r}\n  cpp : {right[:200]!r}")

    def both_bytes(name: str, data: bytes, extra: list | None = None, label: str | None = None):
        label = label or f"{name} {data[:40]!r} {extra}"
        check(label, rust.call_bytes(name, data, extra), cpp.call_bytes(name, data, extra))

    name_wires = build_name_wires()
    for wire in name_wires:
        for start in {0, 1, len(wire) // 2, len(wire)}:
            for limit in {0, len(wire) // 2, len(wire), len(wire) + 3}:
                extra = [start, limit]
                both_bytes("read_name", wire, extra)
                both_bytes("unpack_name", wire, extra)
                both_bytes("skip_name", wire, extra)
            both_bytes("scan_name_wire", wire, [start])
            both_bytes("parse_question", wire, [start, 1])
            both_bytes("parse_question", wire, [start, 0])

    for name in build_pack_names():
        both_bytes("pack_name", name.encode("utf-8"))

    rng = random.Random(20270102)
    # Random name-like fuzz bytes
    for _ in range(600):
        length = rng.randint(0, 80)
        data = bytes(rng.choice([rng.randint(0, 255), rng.randint(0, 63), 0xc0, 0x00, 0x3f, 0x40, 0x80]) for _ in range(length))
        start = rng.randint(0, max(len(data), 1))
        limit = rng.randint(0, len(data) + 4)
        both_bytes("read_name", data, [start, limit])
        both_bytes("unpack_name", data, [start, limit])
        both_bytes("skip_name", data, [start, limit])
        both_bytes("scan_name_wire", data, [start])
        both_bytes("parse_question", data, [start, rng.randint(0, 1)])

    # Headers and questions
    for _ in range(400):
        data = bytes(rng.randint(0, 255) for _ in range(rng.randint(0, 24)))
        both_bytes("parse_header", data)
        both_bytes("parse_question", data, [rng.randint(0, 16), rng.randint(0, 1)])
    questions = build_key_queries()
    for data in questions:
        both_bytes("parse_header", data)
        for offset in {0, 12, len(data)}:
            both_bytes("parse_question", data, [offset, 1])
            both_bytes("parse_question", data, [offset, 0])
        both_bytes("question_key", data)
        for cap in (0, 1, 2, 8, 16, 64, 268):
            both_bytes("write_question_key", data, [cap])

    # Messages: fixtures plus mutations
    messages = build_messages()
    chain_fixture = ROOT / "diting-dns-wire" / "tests" / "fixtures" / "chain.tsv"
    if chain_fixture.exists():
        for line in chain_fixture.read_text(encoding="utf-8").splitlines()[1:]:
            if line.strip():
                messages.append(bytes.fromhex(line.split("\t")[1]))
    all_messages: list[bytes] = list(messages)
    for msg in messages:
        all_messages.append(msg[:-1])
        all_messages.append(msg[: len(msg) // 2])
        all_messages.append(msg + b"\x00")
        for cut in range(0, min(len(msg), 40), 5):
            all_messages.append(msg[:cut])
    for _ in range(600):
        base = rng.choice(messages)
        data = bytearray(base)
        for _ in range(rng.randint(1, 4)):
            if data:
                index = rng.randrange(len(data))
                data[index] = rng.randint(0, 255)
        if rng.random() < 0.3 and data:
            del data[rng.randrange(len(data)) :]
        all_messages.append(bytes(data))
    for _ in range(500):
        all_messages.append(bytes(rng.randint(0, 255) for _ in range(rng.randint(0, 80))))

    for msg in all_messages:
        both_bytes("parse_answer_records", msg)
        both_bytes("parse_response", msg)
        both_bytes("response_chain", msg)
        both_bytes("parse_opt", msg)
        both_bytes("parsed_message", msg)
        for block in (0, 1, 4, 128, 512):
            both_bytes("pad_to_block", msg, [block])
        for max_len in (0, 11, 12, 20, 40, 100, 512, 1232, 4096):
            both_bytes("truncate_udp", msg, [max_len])
        both_bytes("patch_response", msg, [None, 0, 0xbeef, 120])
        if len(msg) >= 4:
            off = ctypes.create_string_buffer(struct.pack("<HHH", 0, 4, 65535), 6)
            check(
                f"patch_response offsets {msg[:20]!r}",
                rust.call("patch_response", [ctypes.create_string_buffer(msg, len(msg)), len(msg), off, 3, 0x1234, 300]),
                cpp.call("patch_response", [ctypes.create_string_buffer(msg, len(msg)), len(msg), off, 3, 0x1234, 300]),
            )

    # RDATA cases and fuzz
    for rtype, rdata in build_rdata_cases():
        wire = b"\x00" * 4 + rdata
        both_bytes("parse_rdata", wire, [4, len(rdata), rtype])
        both_bytes("parse_rdata", wire, [0, len(wire), rtype])
        both_bytes("parse_rdata", wire, [4, len(rdata) + 1, rtype])
    for _ in range(700):
        data = bytes(rng.randint(0, 255) for _ in range(rng.randint(0, 60)))
        start = rng.randint(0, len(data) + 2)
        rdlength = rng.randint(0, len(data) + 2)
        rtype = rng.choice([1, 2, 5, 6, 12, 13, 15, 16, 28, 33, 35, 41, 64, 65, 99, 257, 65535])
        both_bytes("parse_rdata", data, [start, rdlength, rtype])

    for params in build_svc_param_cases():
        both_bytes("decode_svc_params", params)
    for _ in range(500):
        both_bytes("decode_svc_params", bytes(rng.randint(0, 255) for _ in range(rng.randint(0, 40))))

    for value in build_ech_cases():
        both_bytes("ech_public_names", value)
    for _ in range(500):
        both_bytes("ech_public_names", bytes(rng.randint(0, 255) for _ in range(rng.randint(0, 80))))

    for address in build_ip_cases():
        both_bytes("format_ip", address)

    if failures:
        print(f"dns-wire differential: {len(failures)}/{total} failures", file=sys.stderr)
        for failure in failures[:25]:
            print(failure, file=sys.stderr)
        return 1
    print(f"dns-wire differential: {total}/{total} identical")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
