#!/usr/bin/env python3
"""Differential harness for the diting-sniffer-core C ABI kernel.

Compares the C++ implementation in cpp/kernels/sniffer against the Rust
reference cdylib (target/debug/diting_sniffer_core.dll).
"""

from __future__ import annotations

import ctypes
import random
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RUST_LIB = ROOT / "target" / "debug" / "diting_sniffer_core.dll"
CPP_LIB = ROOT / "cpp" / "build-host" / "diting_sniffer_core.dll"
PREFIX = "diting_sniffer"
FIXTURES = ROOT / "diting-sniffer-core" / "tests" / "fixtures"


class FullOracle:
    def __init__(self, path: Path) -> None:
        self.lib = ctypes.CDLL(str(path))
        fn = self.lib.oracle_sniffer_full
        fn.restype = ctypes.c_uint32
        fn.argtypes = [
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_size_t),
        ]
        self.fn = fn

    def classify(self, data: bytes | None) -> tuple[int, bytes]:
        if not data:
            buf, length = None, 0
        else:
            buf = ctypes.create_string_buffer(data, len(data))
            length = len(data)
        out_len = ctypes.c_size_t(0)
        status = self.fn(buf, length, None, 0, ctypes.byref(out_len))
        if status != 3:
            return status, b""
        out = ctypes.create_string_buffer(out_len.value)
        status = self.fn(buf, length, out, out_len.value, ctypes.byref(out_len))
        return status, out.raw[: out_len.value]


class Library:
    def __init__(self, path: Path) -> None:
        self.lib = ctypes.CDLL(str(path))
        abi = getattr(self.lib, PREFIX + "_abi_version")
        abi.restype = ctypes.c_uint32
        abi.argtypes = []
        self.abi_version = abi()
        classify = getattr(self.lib, PREFIX + "_classify")
        classify.restype = ctypes.c_uint32
        classify.argtypes = [
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_size_t),
        ]
        self.classify_fn = classify
        free = getattr(self.lib, PREFIX + "_free_bytes")
        free.restype = None
        free.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        self.free_fn = free

    def classify(self, data: bytes | None) -> tuple[int, bytes | None]:
        out = ctypes.c_void_p()
        out_len = ctypes.c_size_t(0)
        if data is None:
            status = self.classify_fn(None, 0, ctypes.byref(out), ctypes.byref(out_len))
        elif len(data) == 0:
            status = self.classify_fn(None, 0, ctypes.byref(out), ctypes.byref(out_len))
        else:
            buf = ctypes.create_string_buffer(data, len(data))
            status = self.classify_fn(buf, len(data), ctypes.byref(out), ctypes.byref(out_len))
        payload = None
        if out.value and out_len.value:
            payload = ctypes.string_at(out.value, out_len.value)
            self.free_fn(out.value, out_len.value)
        return status, payload


def fixture_blobs() -> list[bytes]:
    blobs: list[bytes] = []
    for filename, column in (("sni.tsv", 1), ("http.tsv", 1)):
        path = FIXTURES / filename
        if not path.exists():
            continue
        lines = path.read_text(encoding="utf-8").splitlines()
        for line in lines[1:]:
            if not line.strip():
                continue
            fields = line.split("\t")
            text = fields[column]
            blobs.append(b"" if text == "-" else bytes.fromhex(text))
    return blobs


def corpus() -> list[bytes]:
    blobs = fixture_blobs()
    extra: list[bytes] = [
        b"",
        b"G",
        b"GET",
        b"GET ",
        b"GET / HTTP/1.1\r\n",
        b"GET / HTTP/1.1\r\nHost: Example.COM\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: ads.example.com:8080\r\n\r\n",
        b"POST /a HTTP/1.1\r\nAccept: */*\r\nHost:  spaced.example  \r\n\r\n",
        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
        b"PRI * HTTP/2.0\r\n\r\nSM",
        b"\x16\x03\x01",
        b"\x16\x03\x01\x00",
        b"\x16\x03\x01\x00\x05",
        b"\x16\x03\x01\x00\x05\x01\x00\x00\x01\x00",
        b"\x16\x03\x03\x00\x00",
        b"\x16\x03\x01\xff\xff",
        b"\x16\x03\x01\x00\x04\x02\x00\x00\x00",
        b"\x16\x02\x01\x00\x05\x01\x00\x00\x01\x00",
        b"OPTIONS * HTTP/1.1\r\nHost: a.b.c\r\n\r\n",
        b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
        b"GET / HTTP/1.1\r\nhost:\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: :80\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: [::1]:80\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: bad host\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: x\r\nHost: y\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: \xff\xfe\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: b\xc3\xbccher.example\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: " + b"a" * 300 + b"\r\n\r\n",
        b"GET / HTTP/1.1\nHost: example.com\n\n",
        b"GET\t/\tHTTP/1.1\r\nHost: example.com\r\n\r\n",
        b" \t\r\nHost: example.com\r\n",
        b"GET / HTTP/1.1\r\nHost: example.com",
        b"GET / HTTP/1.1\r\nHost: example.com\r\n",
        b"GET / HTTP/1.1\r\nHost: example.com\r\nX: y",
    ]
    blobs.extend(extra)
    return blobs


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

    base = corpus()
    cases: list[bytes] = list(base)
    for blob in base:
        if not blob:
            continue
        # Truncations and single-byte mutations probe incremental states.
        for cut in range(0, len(blob), max(1, len(blob) // 12)):
            cases.append(blob[:cut])
        cases.append(blob + b"\x00")
        cases.append(b"\x00" + blob)
        cases.append(blob[:-1])
        cases.append(blob + blob)
    rng = random.Random(20270102)
    for _ in range(2500):
        length = rng.randint(0, 64)
        cases.append(bytes(rng.randint(0, 255) for _ in range(length)))
    for _ in range(1200):
        blob = rng.choice(base)
        if not blob:
            continue
        data = bytearray(blob)
        for _ in range(rng.randint(1, 3)):
            index = rng.randrange(len(data))
            data[index] = rng.randint(0, 255)
        cases.append(bytes(data))

    for index, data in enumerate(cases):
        check(f"classify[{index}] {data[:32]!r}", rust.classify(data), cpp.classify(data))

    check("classify none", rust.classify(None), cpp.classify(None))

    oracle_dir = Path.home() / ".capy" / "work" / "sniffer_oracle"
    rust_oracle_path = oracle_dir / "target" / "release" / "sniffer_oracle.dll"
    cpp_oracle_path = oracle_dir / "sniffer_oracle_cpp.dll"
    if rust_oracle_path.exists() and cpp_oracle_path.exists():
        rust_oracle = FullOracle(rust_oracle_path)
        cpp_oracle = FullOracle(cpp_oracle_path)
        for index, data in enumerate(cases):
            check(
                f"full[{index}] {data[:32]!r}",
                rust_oracle.classify(data),
                cpp_oracle.classify(data),
            )
        check("full none", rust_oracle.classify(None), cpp_oracle.classify(None))
    else:
        print("sniffer oracle DLLs missing; skipped full-struct comparison", file=sys.stderr)

    out = ctypes.c_void_p()
    out_len = ctypes.c_size_t(0)
    buf = ctypes.create_string_buffer(b"GET / HTTP/1.1\r\nHost: a.b\r\n\r\n")
    for label, args in (
        ("null data nonzero", (None, 1)),
    ):
        r_out = ctypes.c_void_p()
        c_out = ctypes.c_void_p()
        r_len = ctypes.c_size_t(7)
        c_len = ctypes.c_size_t(7)
        r_status = rust.classify_fn(args[0], args[1], ctypes.byref(r_out), ctypes.byref(r_len))
        c_status = cpp.classify_fn(args[0], args[1], ctypes.byref(c_out), ctypes.byref(c_len))
        check(label, (r_status, r_len.value, r_out.value), (c_status, c_len.value, c_out.value))

    length = len(buf.raw) - 1
    r_out = ctypes.c_void_p()
    c_out = ctypes.c_void_p()
    r_len = ctypes.c_size_t(0)
    c_len = ctypes.c_size_t(0)
    check(
        "null out",
        rust.classify_fn(buf, length, None, ctypes.byref(r_len)),
        cpp.classify_fn(buf, length, None, ctypes.byref(c_len)),
    )
    check(
        "null out_len",
        rust.classify_fn(buf, length, ctypes.byref(r_out), None),
        cpp.classify_fn(buf, length, ctypes.byref(c_out), None),
    )
    rust.free_fn(None, 0)
    cpp.free_fn(None, 0)

    if failures:
        print(f"sniffer differential: {len(failures)}/{total} failures", file=sys.stderr)
        for failure in failures[:20]:
            print(failure, file=sys.stderr)
        return 1
    print(f"sniffer differential: {total}/{total} identical")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
