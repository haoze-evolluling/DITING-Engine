#!/usr/bin/env python3
"""Differential harness for the diting-request-core C ABI kernel.

Compares the C++ implementation in cpp/kernels/request against the Rust reference
cdylib built from the pre-migration crate (target/debug/diting_request_core.dll).
"""

from __future__ import annotations

import ctypes
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RUST_LIB = ROOT / "target" / "debug" / "diting_request_core.dll"
CPP_LIB = ROOT / "cpp" / "build-host" / "diting_request_core.dll"
PREFIX = "diting_request"


class Library:
    def __init__(self, path: Path) -> None:
        self.lib = ctypes.CDLL(str(path))
        abi = getattr(self.lib, PREFIX + "_abi_version")
        abi.restype = ctypes.c_uint32
        abi.argtypes = []
        self.abi_version = abi()
        new = getattr(self.lib, PREFIX + "_new")
        new.restype = ctypes.c_uint32
        new.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_void_p)]
        self.new_fn = new
        match = getattr(self.lib, PREFIX + "_match")
        match.restype = ctypes.c_uint32
        match.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_size_t),
        ]
        self.match_fn = match
        close = getattr(self.lib, PREFIX + "_close")
        close.restype = None
        close.argtypes = [ctypes.c_void_p]
        self.close_fn = close
        free = getattr(self.lib, PREFIX + "_free_bytes")
        free.restype = None
        free.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        self.free_fn = free

    def new(self, payload: bytes | None) -> tuple[int, int | None]:
        handle = ctypes.c_void_p()
        if payload is None:
            status = self.new_fn(None, 0, ctypes.byref(handle))
        elif len(payload) == 0:
            status = self.new_fn(None, 0, ctypes.byref(handle))
        else:
            buf = ctypes.create_string_buffer(payload, len(payload))
            status = self.new_fn(buf, len(payload), ctypes.byref(handle))
        return status, handle.value

    def match(self, handle: int | None, payload: bytes | None) -> tuple[int, bytes | None]:
        out = ctypes.c_void_p()
        out_len = ctypes.c_size_t(0)
        if payload is None:
            status = self.match_fn(handle, None, 0, ctypes.byref(out), ctypes.byref(out_len))
        elif len(payload) == 0:
            status = self.match_fn(handle, None, 0, ctypes.byref(out), ctypes.byref(out_len))
        else:
            buf = ctypes.create_string_buffer(payload, len(payload))
            status = self.match_fn(handle, buf, len(payload), ctypes.byref(out), ctypes.byref(out_len))
        data = None
        if out.value and out_len.value:
            data = ctypes.string_at(out.value, out_len.value)
            self.free_fn(out.value, out_len.value)
        return status, data

    def close(self, handle: int | None) -> None:
        self.close_fn(handle)


def encode_rules(rules: list[tuple[str, str]]) -> bytes:
    out = bytearray(struct.pack("<q", len(rules)))
    for kind, pattern in rules:
        for text in (kind, pattern):
            raw = text.encode("utf-8")
            out += struct.pack("<I", len(raw)) + raw
    return bytes(out)


def encode_match(scheme: str, host: str, path: str) -> bytes:
    out = bytearray()
    for text in (scheme, host, path):
        raw = text.encode("utf-8")
        out += struct.pack("<I", len(raw)) + raw
    return bytes(out)


def main() -> int:
    if not RUST_LIB.exists():
        raise SystemExit(f"missing Rust reference library: {RUST_LIB}")
    if not CPP_LIB.exists():
        raise SystemExit(f"missing C++ library: {CPP_LIB}")
    rust = Library(RUST_LIB)
    cpp = Library(CPP_LIB)
    failures: list[str] = []
    total = 0

    def check(label: str, left, right) -> None:
        nonlocal total
        total += 1
        if left != right:
            failures.append(f"{label}\n  rust: {left!r}\n  cpp : {right!r}")

    check("abi", rust.abi_version, cpp.abi_version)

    rule_sets: list[list[tuple[str, str]]] = [
        [],
        [("block", "ads.test/track"), ("allow", "ads.test/track/ok")],
        [("block", "ads.test/track"), ("allow", "ads.test/track/ok"), ("allow", "ads.test/track")],
        [
            ("block", "ads.test/track"),
            ("allow", "ads.test/track/ok"),
            ("allow", "ads.test/track"),
            ("block", "https://ads.test/p"),
            ("block", "/telemetry/*"),
            ("allow", "/telemetry/collect"),
            ("block", "*.ads.test/a*b.js"),
            ("block", "*pixel*"),
            ("block", "https://tie.test/x"),
            ("allow", "https://tie.test/x"),
            ("block", "dupe.test/x"),
            ("block", "dupe.test/x"),
            ("block", "https://例子.example/路径"),
            ("block", "例え.test/広告"),
            ("block", "/Äpfel/*"),
        ],
        [
            ("block", "https://ads.test/spy"),
            ("block", "ads.test./track"),
            ("block", "https://port.test.:8443/p"),
            ("allow", "http://plain.example/x"),
            ("block", "ftp://ads.example/x"),
            ("deny", "ads.example/x"),
        ],
    ]
    hosts = [
        "ads.test", "ads.test:443", "ads.test:80", "ads.test:8443", "ads.test.", "ads.test.:443",
        " A.Test ", "x.ads.test", "sub.ads.test", "[::1]:443", "[::1]", "a:b:c", "a[bc]:80",
        "EXAMPLE.TEST", "例え.test", "例子.example", "other.test", "", "ads.test:",
        "ads.test:00080", "ads.test:80.", "a.b.c.d:8443", "ADS.TEST:443",
    ]
    schemes = ["http", "https", "HTTPS", "ftp", ""]
    paths = ["/", "", "/track", "/track/ok", "/track/no", "/p", "/pixel.gif", "/a/b.js",
             "/a/b", "/x/y", "/telemetry/collect", "/telemetry/other", "/広告/1", "/äpfel/foo",
             "/spy", "/x"]

    for rules in rule_sets:
        payload = encode_rules(rules)
        rust_status, rust_handle = rust.new(payload)
        cpp_status, cpp_handle = cpp.new(payload)
        check(f"new status {rules[:2]}", rust_status, cpp_status)
        if rust_status != 0 or cpp_status != 0:
            continue
        try:
            for scheme in schemes:
                for host in hosts:
                    for path in paths:
                        request = encode_match(scheme, host, path)
                        check(
                            f"match {rules[:1]} {scheme!r} {host!r} {path!r}",
                            rust.match(rust_handle, request),
                            cpp.match(cpp_handle, request),
                        )
        finally:
            rust.close(rust_handle)
            cpp.close(cpp_handle)

    invalid_payloads: list[tuple[str, bytes | None]] = [
        ("none", None),
        ("empty", b""),
        ("short", b"\x00"),
        ("zero-count", b"\x00" * 8),
        ("negative-count", b"\xff" * 8),
        ("huge-count", struct.pack("<q", 2**63 - 1)),
        ("count-too-large", struct.pack("<q", 2)),
        ("trailing", encode_rules([("block", "a.test")]) + b"\x00"),
        ("bad-utf8-kind", struct.pack("<q", 1) + struct.pack("<I", 1) + b"\xff" + struct.pack("<I", 1) + b"x"),
        ("truncated-text", struct.pack("<q", 1) + struct.pack("<I", 100) + b"abc"),
        ("missing-pattern", struct.pack("<q", 1) + struct.pack("<I", 5) + b"block"),
    ]
    for label, payload in invalid_payloads:
        check(f"new invalid {label}", rust.new(payload)[0], cpp.new(payload)[0])

    rules_payload = encode_rules([("block", "https://a.example/x")])
    rust_handle = rust.new(rules_payload)[1]
    cpp_handle = cpp.new(rules_payload)[1]
    try:
        bad_requests: list[tuple[str, bytes | None]] = [
            ("none", None),
            ("empty", b""),
            ("short", b"\x00"),
            ("bad-utf8", struct.pack("<I", 1) + b"\xff" + struct.pack("<I", 1) + b"a" + struct.pack("<I", 1) + b"/"),
            ("trailing", encode_match("https", "a.example", "/x") + b"\x00"),
            ("huge-len", struct.pack("<I", 1000) + b"a"),
        ]
        for label, payload in bad_requests:
            check(f"match invalid {label}", rust.match(rust_handle, payload), cpp.match(cpp_handle, payload))

        out = ctypes.c_void_p()
        out_len = ctypes.c_size_t(0)
        buf = ctypes.create_string_buffer(encode_match("https", "a.example", "/x"))
        check(
            "match null handle",
            rust.match_fn(None, buf, len(buf.raw) - 1, ctypes.byref(out), ctypes.byref(out_len)),
            cpp.match_fn(None, buf, len(buf.raw) - 1, ctypes.byref(out), ctypes.byref(out_len)),
        )
        check(
            "match null out",
            rust.match_fn(rust_handle, buf, len(buf.raw) - 1, None, ctypes.byref(out_len)),
            cpp.match_fn(cpp_handle, buf, len(buf.raw) - 1, None, ctypes.byref(out_len)),
        )
        check(
            "match null out_len",
            rust.match_fn(rust_handle, buf, len(buf.raw) - 1, ctypes.byref(out), None),
            cpp.match_fn(cpp_handle, buf, len(buf.raw) - 1, ctypes.byref(out), None),
        )
        check(
            "match null request nonzero",
            rust.match_fn(rust_handle, None, 1, ctypes.byref(out), ctypes.byref(out_len)),
            cpp.match_fn(cpp_handle, None, 1, ctypes.byref(out), ctypes.byref(out_len)),
        )
    finally:
        rust.close(rust_handle)
        cpp.close(cpp_handle)
        rust.close(None)
        cpp.close(None)
        rust.free_fn(None, 0)
        cpp.free_fn(None, 0)

    if failures:
        print(f"request differential: {len(failures)}/{total} failures", file=sys.stderr)
        for failure in failures[:20]:
            print(failure, file=sys.stderr)
        return 1
    print(f"request differential: {total}/{total} identical")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
