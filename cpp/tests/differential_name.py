#!/usr/bin/env python3
"""Differential harness for diting-name-core.

Compares cpp/kernels/name against the Rust reference. The Rust side has no
cdylib, so a temporary oracle crate under ~/.capy/work/name_oracle wraps the
crate and a g++ shim wraps the C++ implementation with the same symbols.
"""

from __future__ import annotations

import ctypes
import random
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ORACLE_DIR = Path(os.environ.get("DITING_ORACLE_DIR", str(Path.home() / ".capy" / "work" / "name_oracle")))
RUST_LIB = ORACLE_DIR / "target" / "release" / "name_oracle.dll"
CPP_LIB = ORACLE_DIR / "name_oracle_cpp.dll"


class Library:
    def __init__(self, path: Path) -> None:
        self.lib = ctypes.CDLL(str(path))
        self.valid = self.lib.oracle_name_valid_parsed_name
        self.valid.restype = ctypes.c_uint8
        self.valid.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        self.cls = self.lib.oracle_name_dns_label_class
        self.cls.restype = ctypes.c_uint8
        self.cls.argtypes = [ctypes.c_uint8]
        self.ech = self.lib.oracle_name_is_ech_public_name
        self.ech.restype = ctypes.c_uint8
        self.ech.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        self.options = {}
        for name in ("to_punycode_name", "clean_validated_name", "clean_server_name"):
            fn = getattr(self.lib, "oracle_name_" + name)
            fn.restype = ctypes.c_uint32
            fn.argtypes = [
                ctypes.c_void_p,
                ctypes.c_size_t,
                ctypes.c_void_p,
                ctypes.c_size_t,
                ctypes.POINTER(ctypes.c_size_t),
            ]
            self.options[name] = fn

    @staticmethod
    def _ptr(data: bytes):
        if not data:
            return None, 0
        buf = ctypes.create_string_buffer(data, len(data))
        return buf, len(data)

    def text_fn(self, fn, data: bytes) -> int:
        buf, length = self._ptr(data)
        return fn(buf, length)

    def option_fn(self, name: str, data: bytes):
        fn = self.options[name]
        buf, length = self._ptr(data)
        out_len = ctypes.c_size_t(0)
        status = fn(buf, length, None, 0, ctypes.byref(out_len))
        if status != 3:
            return status, b""
        out = ctypes.create_string_buffer(out_len.value)
        status = fn(buf, length, out, out_len.value, ctypes.byref(out_len))
        if status != 0:
            return status, b""
        return status, out.raw[: out_len.value]


def utf8(codepoints: list[int]) -> bytes:
    return "".join(chr(cp) for cp in codepoints).encode("utf-8")


def corpus() -> tuple[list[bytes], list[bytes]]:
    names: list[str] = [
        "", ".", "..", "...", "a", "a.", ".a", "a..b", "a.b.", "A.B", "a-b.c", "a_b.c",
        "-a.b", "a-.b", "0.1.2.3", "localhost", "*.example.com", "*", "a*b.c",
        "a b.c", "a/b", "a:b", "a@b", "xn--bcher-kva.example", "xn--", "xn--a",
        "example.test:443", "[::1]", "cloudflare-ech.com", "CLOUDFLARE-ECH.COM",
        "cloudflare-ech.com.", "cloudflare-ech.com..", "sub.cloudflare-ech.com",
        "a.cloudflare-ech.com", "cloudflare-ech.com.evil.com", "xcloudflare-ech.com",
        "cloudflare-ech.co", "cloudflare-ech.com:443", " cloudflare-ech.com ",
        "a" * 63 + ".com", "a" * 64 + ".com", "a" * 253, "a" * 254,
        ("a" * 63 + ".") * 3 + "a" * 61, ("a" * 63 + ".") * 3 + "a" * 62,
        "bücher.example", "例え.テスト", "full\uff11.test", "a\u3002b", "*.bücher.example",
        "Plain.Example.", "not a host", "straße.de", "İstanbul.tr", "ΑΘΗΝΑ.gr",
        "МОСКВА.рф", "例子.测试", "😀.example", "a\u00a0b.com", "a\u200bb.com",
        "a\tb.com", "a\nb.com", "a\x00b.com", "a\x7fb.com", "a\u0085b.com",
        "e\u0301.example", "\u212a.example", "\ufb01.example", "a\u00dfb.de",
    ]
    blobs: list[bytes] = [n.encode("utf-8") for n in names]
    blobs += [
        b"\xff", b"\x80", b"a\xffb", b"\xc3", b"\xc3\x28", b"\xe2\x82", b"\xf0\x9f\x98\x80",
        b"a\x00b", b"\x00", b"abc\x00", b"a\x7fb", b"a\x1fb", b"*.a..b",
        b"*.", b"*.a", b"*.a.", b"**.a", b"a.:443", b"a:443", b"a:", b":443",
        b"a:44x", b"a]b:80", b"[::1]:80", b"a:80:90", b"*.a:80",
        b"\xef\xbc\xa1.\xef\xbc\xa2",  # fullwidth A.B
        b"\xe3\x80\x82", b"\xef\xbd\xa1", b"\xef\xbc\x8e", b"\xe3\x80\x82a",
        b"a\xe3\x80\x82", b"a\xe3\x80\x82\xe3\x80\x82b",
        b"a" * 768, b"a" * 769, b"a." * 127 + b"a", b"a." * 128 + b"a",
        b"*.a" * 1, b"*.a.b" * 100,
    ]
    return [n.encode("utf-8") for n in names], blobs


def fuzz_blobs(count: int) -> tuple[list[bytes], list[bytes]]:
    rng = random.Random(20270102)
    ascii_pool = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_*:/[]@ \t\x00\x7f"
    uni_pool = [
        0x41, 0x5A, 0x61, 0x7A, 0x30, 0x2E, 0x2D, 0x5F, 0x2A, 0x3A, 0x2F, 0x20,
        0xDF, 0xFC, 0xDC, 0x130, 0x131, 0x130, 0x3A3, 0x3C2, 0x3C3, 0x410, 0x430,
        0x4E2D, 0x6587, 0x4F8B, 0x5B50, 0x3002, 0xFF0E, 0xFF61, 0xFF21, 0xFF5A,
        0xFF01, 0xFF5E, 0x1F600, 0x00A0, 0x200B, 0x0301, 0x212A, 0xFB01, 0x00AD,
        0x0085, 0x0009, 0x000A, 0x0000, 0x007F, 0x0080, 0x009F, 0x10FFFF, 0xE000,
        0x2028, 0x2029, 0xFEFF, 0x0130, 0x00B5, 0x0345, 0x1E9E,
    ]
    texts: list[bytes] = []
    blobs: list[bytes] = []
    for _ in range(count // 4):
        length = rng.randint(0, 24)
        texts.append("".join(rng.choice(ascii_pool) for _ in range(length)).encode())
    for _ in range(count // 4):
        length = rng.randint(0, 16)
        texts.append(utf8([rng.choice(uni_pool) for _ in range(length)]))
    for _ in range(count // 4):
        length = rng.randint(0, 16)
        blobs.append(bytes(rng.randint(0, 255) for _ in range(length)))
    for _ in range(count // 4):
        # Mix labels with interesting lengths around limits.
        labels = []
        for _ in range(rng.randint(1, 4)):
            labels.append(utf8([rng.choice(uni_pool) for _ in range(rng.randint(1, 12))]))
        sep = rng.choice([b".", b"\xe3\x80\x82", b"\xef\xbc\x8e", b"\xef\xbd\xa1"])
        prefix = rng.choice([b"", b"*.", b"*."])
        suffix = rng.choice([b"", b".", b"..", b":443", b":80x"])
        blobs.append(prefix + sep.join(labels) + suffix)
    return texts, blobs


def main() -> int:
    if not RUST_LIB.exists() or not CPP_LIB.exists():
        raise SystemExit(f"missing oracle DLLs: {RUST_LIB} / {CPP_LIB}")
    rust = Library(RUST_LIB)
    cpp = Library(CPP_LIB)
    failures: list[str] = []
    total = 0

    def check(label: str, left, right) -> None:
        nonlocal total
        total += 1
        if left != right:
            failures.append(f"{label}\n  rust: {left!r}\n  cpp : {right!r}")

    for byte in range(256):
        check(f"dns_label_class({byte})", rust.cls(byte), cpp.cls(byte))

    texts, blobs = corpus()
    fuzz_texts, fuzz_raw = fuzz_blobs(8000)
    all_texts = texts + fuzz_texts
    all_blobs = blobs + fuzz_raw

    for data in all_texts:
        check(f"valid_parsed_name {data!r}", rust.text_fn(rust.valid, data), cpp.text_fn(cpp.valid, data))
        check(f"is_ech_public_name {data!r}", rust.text_fn(rust.ech, data), cpp.text_fn(cpp.ech, data))
    for data in all_blobs:
        for name in ("to_punycode_name", "clean_validated_name", "clean_server_name"):
            check(f"{name} {data!r}", rust.option_fn(name, data), cpp.option_fn(name, data))

    if failures:
        print(f"name differential: {len(failures)}/{total} failures", file=sys.stderr)
        for failure in failures[:25]:
            print(failure, file=sys.stderr)
        return 1
    print(f"name differential: {total}/{total} identical")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
