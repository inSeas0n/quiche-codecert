#!/usr/bin/env python3
"""Builds static BoringSSL (ssl + crypto) with -DOPENSSL_NO_ASM=ON (zero NASM/libclang).

Used in CI and fresh workstation setups to provide `third_party/boringssl_build/`
for linking `cloudflare/quiche@0.30.2` with `--no-default-features --features ffi`.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description="Build static BoringSSL with OPENSSL_NO_ASM=ON")
    parser.add_argument("--repo", default=".")
    parser.add_argument(
        "--boringssl-url",
        default="https://github.com/google/boringssl.git",
        help="Upstream BoringSSL repository URL",
    )
    parser.add_argument(
        "--boringssl-ref",
        default="0.20251002.0",
        help="Upstream BoringSSL tag/ref",
    )
    args = parser.parse_args()

    repo = Path(args.repo).resolve()
    src_dir = repo / "third_party/boringssl"
    build_dir = repo / "third_party/boringssl_build"
    build_dir.mkdir(parents=True, exist_ok=True)

    lib_names = ("ssl.lib", "crypto.lib") if os.name == "nt" else ("libssl.a", "libcrypto.a")
    if all((build_dir / n).exists() for n in lib_names):
        print(f"BoringSSL static libs already present in {build_dir}")
        return 0

    if not src_dir.exists():
        git_ssl = ["-c", "http.sslBackend=openssl"] if os.name == "nt" else []
        subprocess.run(
            [
                "git",
                *git_ssl,
                "clone",
                "--depth",
                "1",
                "--branch",
                args.boringssl_ref,
                args.boringssl_url,
                str(src_dir),
            ],
            check=True,
        )

    cmake_build = build_dir / "_cmake"
    cmake_args = [
        "cmake",
        "-S", str(src_dir),
        "-B",
        str(cmake_build),
        "-G",
        "Ninja",
        "-DBUILD_TESTING=OFF",
        "-DOPENSSL_NO_ASM=ON",
        "-DCMAKE_POSITION_INDEPENDENT_CODE=ON",
        "-DCMAKE_BUILD_TYPE=Release",
    ]
    if os.name == "nt":
        cmake_args.append("-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreadedDLL")
    subprocess.run(cmake_args, check=True)
    subprocess.run(
        ["cmake", "--build", str(cmake_build), "--target", "ssl", "crypto", "--parallel"],
        check=True,
    )

    for lib in lib_names:
        found = list(cmake_build.rglob(lib))
        if not found:
            print(f"ERROR: built {lib} not found under {cmake_build}", file=sys.stderr)
            return 1
        shutil.copy2(found[0], build_dir / lib)

    print(f"Built BoringSSL static libs into {build_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
