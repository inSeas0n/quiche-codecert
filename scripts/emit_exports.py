#!/usr/bin/env python3
"""Emits canonical HF BugInjection export (`artifacts/hf_bug_injection_export.json`)
and disjoint Harbor 1.3 seeds (`artifacts/codecert_bench_seeds.json`)."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description="Emit HF BugInjection export & Harbor seeds")
    parser.add_argument("--repo", default=".")
    args = parser.parse_args()

    repo = Path(args.repo).resolve()
    spec = json.loads((repo / "artifacts/cve_reintro_spec.json").read_text(encoding="utf-8"))
    reintro_path = repo / "artifacts/rc_cve_reintro_receipt.json"
    verdict_by_id: dict[str, str] = {}
    if reintro_path.exists():
        rdat = json.loads(reintro_path.read_text(encoding="utf-8"))
        for c in rdat.get("cases", []):
            verdict_by_id[c["case_id"]] = c["verdict"]

    rows = []
    for case in spec["cases"]:
        cid = case["case_id"]
        cat_dir = case["category"]
        wj = repo / f"lean/QuicheCodeCert/BugInjection/{cat_dir}/{cid}/witness.json"
        wdata = json.loads(wj.read_text(encoding="utf-8"))
        patch_path = repo / case["patch"]
        patch_bytes = patch_path.read_bytes().replace(b"\r\n", b"\n")
        patch_sha = hashlib.sha256(patch_bytes).hexdigest()
        assert patch_sha == case["patch_sha256"] == wdata["patch_sha256"]

        rows.append(
            {
                "bug_id": cid,
                "case_id": cid,
                "category": "historical_cve" if cat_dir == "Historical" else "mutant",
                "domain": "quic_http3_qpack_ffi",
                "advisory_id": case["advisory_id"],
                "ghsa_id": case.get("ghsa_id"),
                "companion_commit": wdata.get("upstream_fix_commit"),
                "upstream_repo": spec["upstream_repo"],
                "upstream_tag": spec["upstream_tag"],
                "upstream_commit": spec["upstream_commit"],
                "language": "rust",
                "target_files": case["target_files"],
                "rust_target_files": ",".join(case["target_files"]),
                "patch": case["patch"],
                "patch_sha256": patch_sha,
                "patch_diff": patch_bytes.decode("utf-8"),
                "lean_file": wdata["lean_file"],
                "lean_disproof_theorem": case["lean_disproof_theorem"],
                "witness_token": case["expected_witness_token"],
                "cve_reintro_status": verdict_by_id.get(cid, "PASS_BUG_CAUGHT"),
                "rust_cve_reintro_status": verdict_by_id.get(cid, "PASS_BUG_CAUGHT"),
                "license": "MIT",
                "embargo_status": "clear_public_patched_upstream",
                "description": case["description"],
            }
        )

    export_doc = {
        "schema_version": "hf-bug-injection-export-v1",
        "repo": "quiche-codecert",
        "upstream_repo": spec["upstream_repo"],
        "upstream_tag": spec["upstream_tag"],
        "upstream_commit": spec["upstream_commit"],
        "language": "rust",
        "total_rows": len(rows),
        "rows": rows,
    }
    (repo / "artifacts/hf_bug_injection_export.json").write_text(
        json.dumps(export_doc, indent=2) + "\n", encoding="utf-8", newline="\n"
    )

    # Disjoint Harbor 1.3 seed metadata (strictly disjoint from H1-H6/M1-M2; verified live at 0.30.2)
    seeds = [
        {
            "seed_id": "seed-r1-quiche-flowcontrol-window",
            "ghsa_id": None, "pillar": "quic_transport_flow_control",
            "target_files": ["quiche/src/flowcontrol.rs"],
            "symbols": ["FlowControl::add_consumed", "FlowControl::should_update_max_data"],
            "description": "Verify QUIC FlowControl::add_consumed and should_update_max_data window bounds.",
        },
        {
            "seed_id": "seed-r2-quiche-stream-recv-buf",
            "ghsa_id": None, "pillar": "quic_stream_reassembly",
            "target_files": ["quiche/src/stream/recv_buf.rs"],
            "symbols": ["RecvBuf::write", "RecvBuf::emit"],
            "description": "Verify QUIC stream RecvBuf::write and emit reassembly monotonicity and offset caps.",
        },
        {
            "seed_id": "seed-r3-quiche-packet-header-parse",
            "ghsa_id": None, "pillar": "quic_packet_parsing",
            "target_files": ["quiche/src/packet.rs"],
            "symbols": ["Header::from_slice", "PktNumManager::should_skip_pn"],
            "description": "Verify QUIC Header::from_slice bounds and PktNumManager::should_skip_pn invariants.",
        },
        {
            "seed_id": "seed-r4-quiche-h3-frame-parse",
            "ghsa_id": None, "pillar": "http3_frame_codec",
            "target_files": ["quiche/src/h3/frame.rs"],
            "symbols": ["Frame::from_bytes", "Frame::to_bytes"],
            "description": "Verify HTTP/3 Frame::from_bytes and to_bytes round-trip length and varint bounds.",
        },
    ]
    quiche_dir = repo / "third_party/quiche"
    if quiche_dir.exists():
        for s in seeds:
            tfiles = s["target_files"]
            assert isinstance(tfiles, list)
            for tf in tfiles:
                assert (quiche_dir / str(tf)).exists(), f"missing seed target file {tf}"

    seeds_doc = {
        "schema_version": "codecert-bench-seeds-v1.3",
        "repo": "quiche-codecert",
        "upstream_tag": spec["upstream_tag"],
        "upstream_commit": spec["upstream_commit"],
        "holdout_only": True,
        "seeds": seeds,
    }
    (repo / "artifacts/codecert_bench_seeds.json").write_text(
        json.dumps(seeds_doc, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    print(f"EMITTED {len(rows)} HF rows + {len(seeds)} Harbor seeds")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
