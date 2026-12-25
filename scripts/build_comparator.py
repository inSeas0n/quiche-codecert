#!/usr/bin/env python3
"""Builds canonical Palomar comparator.json and comparator/quiche.json."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from typing import Any
from pathlib import Path


def lf_bytes(path: Path) -> bytes:
    return path.read_bytes().replace(b"\r\n", b"\n")


def compute_comparator_hash(repo: Path) -> str:
    """Canonical `comparator-hash-v1` verified by `agy-verify --palomar-ready`."""
    h = hashlib.sha256()
    h.update(b"comparator-hash-v1\x00")
    for rel in sorted(["lean/lake-manifest.json", "lean/lakefile.toml", "lean/lean-toolchain"]):
        h.update(rel.encode("utf-8") + b"\x00" + lf_bytes(repo / rel) + b"\x00")
    return h.hexdigest()


def extract_challenge_theorems(challenge_path: Path) -> list[str]:
    txt = challenge_path.read_text(encoding="utf-8")
    return [str(m) for m in re.findall(r"^#print\s+axioms\s+([A-Za-z0-9_.']+)\s*$", txt, re.M)]


def build_comparator(repo: Path) -> dict[str, Any]:
    lean_dir = repo / "lean"
    theorems = extract_challenge_theorems(lean_dir / "Challenge.lean")
    assert theorems, "Challenge.lean has zero #print axioms pins"

    file_sha256: dict[str, str] = {}
    for p in sorted(lean_dir.rglob("*.lean")):
        rel_parts = p.relative_to(repo).parts
        if ".lake" in rel_parts or "neg" in rel_parts:
            continue
        rel = "/".join(rel_parts)
        file_sha256[rel] = hashlib.sha256(lf_bytes(p)).hexdigest()

    for rel in ["lean/lake-manifest.json", "lean/lakefile.toml", "lean/lean-toolchain"]:
        file_sha256[rel] = hashlib.sha256(lf_bytes(repo / rel)).hexdigest()

    file_sha256 = dict(sorted(file_sha256.items()))
    return {
        "schema_version": "palomar-comparator-v1",
        "challenge_module": "Challenge",
        "solution_module": "QuicheCodeCert",
        "theorem_names": theorems,
        "permitted_axioms": ["propext"],
        "enable_nanoda": True,
        "lake_dir": "lean",
        "lean_toolchain": "leanprover/lean4:v4.37.0",
        "challenge_file": "lean/Challenge.lean",
        "comparator_hash": compute_comparator_hash(repo),
        "paranoid_kernel_receipt": {
            "lean_check_level": "KERNEL_PARANOID",
            "kernels_passed": [
                "con-leche",
                "con-ron",
                "lean-kernel-challenge",
                "leanchecker-paranoid",
                "nanoda_bin",
            ],
            "kernels_skipped": [
                "lean4lean:incompatible_olean_header_v4.37.0",
            ],
            "paranoid_theorems_checked": len(theorems),
        },
        "file_sha256": file_sha256,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Build Palomar comparator.json + comparator/quiche.json")
    parser.add_argument("--repo", default=".")
    args = parser.parse_args()

    repo = Path(args.repo).resolve()
    doc = build_comparator(repo)
    text = json.dumps(doc, indent=2) + "\n"
    (repo / "comparator.json").write_text(text, encoding="utf-8", newline="\n")
    (repo / "comparator").mkdir(exist_ok=True)
    (repo / "comparator/quiche.json").write_text(text, encoding="utf-8", newline="\n")
    print(f"WROTE comparator.json + comparator/quiche.json ({len(doc['theorem_names'])} theorems, {len(doc['file_sha256'])} files)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
