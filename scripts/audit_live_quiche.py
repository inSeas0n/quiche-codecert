#!/usr/bin/env python3
"""Live comment-stripped upstream pin & GHSA surface auditor for cloudflare/quiche@0.30.2."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from trust_audit import strip_rust_comments_and_mask_literals  # noqa: E402

SURFACE_CHECKS: list[tuple[str, str, str, list[str]]] = [
    (
        "H1_CVE_2025_7054",
        "quiche/src/lib.rs",
        "Snapshot RETIRE_CONNECTION_ID emission loop (`for seq_num in retire_dcid_seqs`)",
        ["let retire_dcid_seqs = self.ids.retire_dcid_seqs();", "for seq_num in retire_dcid_seqs"],
    ),
    (
        "H2_CVE_2026_12707",
        "quiche/src/lib.rs",
        "Deferred ReusedSourceConnectionId emission after insert_path",
        ["let reused_cid_info = match in_scid_pid", "let pid = self.paths.insert_path(path, self.is_server)?;"],
    ),
    (
        "H3_CVE_2026_12708",
        "tokio-quiche/src/http3/driver/datagram.rs",
        "Bounded PendingDgramBuffer eviction at PENDING_DGRAM_CAPACITY",
        ["PENDING_DGRAM_CAPACITY", "if self.dgrams.len() >= PENDING_DGRAM_CAPACITY", "self.pop_oldest();"],
    ),
    (
        "H4_CVE_2026_12523",
        "quiche/src/h3/qpack/decoder.rs",
        "RFC 9114 §4.2.2 32-byte per-field overhead in FieldListSizeTracker",
        ["struct FieldListSizeTracker", "checked_sub(32)", "HeaderListTooLarge"],
    ),
    (
        "H5_CVE_2025_4820_legacy",
        "quiche/src/recovery/congestion/recovery.rs",
        "Optimistic ACK skipped packet-number check in LegacyRecovery",
        ["skip_pn.is_some_and", "Error::OptimisticAckDetected"],
    ),
    (
        "H5_CVE_2025_4820_gcongestion",
        "quiche/src/recovery/gcongestion/recovery.rs",
        "Optimistic ACK skipped packet-number check in GRecovery",
        ["skip_pn.is_some_and", "Error::OptimisticAckDetected"],
    ),
    (
        "H6_CVE_2026_11941",
        "quiche/src/ffi.rs",
        "Borrowing quiche_connection_id_iter_next and owning quiche_conn_retired_scid_iter",
        ["iter.cids.get(iter.index)", "pub extern \"C\" fn quiche_conn_retired_scid_iter"],
    ),
    (
        "M1_ACTIVE_CID_LIMIT",
        "quiche/src/cid.rs",
        "RFC 9000 active_connection_id_limit capacity enforcement",
        ["if self.inner.len() >= self.capacity", "return Err(Error::IdLimit);"],
    ),
    (
        "M2_H3_HEADERS_EARLY_LIMIT",
        "quiche/src/h3/stream.rs",
        "Early HEADERS frame payload length rejection in set_frame_payload_len",
        ["if len > self.max_encoded_headers_payload_size", "return Err(Error::ExcessiveLoad);"],
    ),
]


def run_live_audit(repo: Path) -> dict[str, object]:
    pin_path = repo / "artifacts/upstream_pin.json"
    pin = json.loads(pin_path.read_text(encoding="utf-8"))
    quiche_dir = repo / pin.get("checkout_path", "third_party/quiche")
    if not quiche_dir.exists():
        return {
            "schema_version": "quiche-live-audit-v1",
            "upstream_target": f"cloudflare/quiche@{pin['tag']}",
            "upstream_commit": pin["commit"],
            "checkout_present": False,
            "pin_verified": False,
            "surface_checks_total": len(SURFACE_CHECKS),
            "surface_checks_passed": 0,
            "unpatched_defects": len(SURFACE_CHECKS),
            "auto_embargo_latched": True,
            "ghsa_patched_verified": False,
            "status": "FAIL_MISSING_UPSTREAM_CHECKOUT",
        }

    # 1. Verify 100% LF-canonical SHA-256 pin parity across all pinned files
    pin_mismatches: list[str] = []
    for rel, expected_sha in pin["file_sha256"].items():
        p = quiche_dir / rel
        if not p.exists():
            pin_mismatches.append(f"missing:{rel}")
            continue
        actual = hashlib.sha256(p.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
        if actual != expected_sha:
            pin_mismatches.append(f"sha_mismatch:{rel}")

    # 2. Verify all surface checks on comment-stripped upstream Rust source
    check_results = []
    passed_checks = 0
    for cid, rel, desc, needles in SURFACE_CHECKS:
        assert rel in pin["file_sha256"], f"audited file {rel} missing from upstream_pin.json"
        raw = (quiche_dir / rel).read_text(encoding="utf-8")
        code = strip_rust_comments_and_mask_literals(raw, mask_strings=False)
        missing = [nd for nd in needles if nd not in code]
        ok = not missing
        if ok:
            passed_checks += 1
        check_results.append(
            {
                "id": cid,
                "file": rel,
                "description": desc,
                "ok": ok,
                "missing_anchors": missing,
            }
        )

    unpatched = len(SURFACE_CHECKS) - passed_checks
    reintro_path = repo / "artifacts/rc_cve_reintro_receipt.json"
    reintro_ok = False
    if reintro_path.exists():
        rdat = json.loads(reintro_path.read_text(encoding="utf-8"))
        cases = rdat.get("cases", [])
        reintro_ok = (
            bool(rdat.get("passed"))
            and bool(rdat.get("live_repo_unchanged"))
            and len(cases) >= 8
            and all(c.get("verdict") == "PASS_BUG_CAUGHT" for c in cases)
        )

    parity_path = repo / "artifacts/rust_parity_receipt.json"
    parity_ok = False
    if parity_path.exists():
        pdat = json.loads(parity_path.read_text(encoding="utf-8"))
        parity_ok = (
            pdat.get("status") == "PASS_EXACT_PARITY"
            and pdat.get("matched_vectors") == pdat.get("total_vectors")
            and not pdat.get("mismatches")
            and not pdat.get("zero_day_embargo_triggered", True)
        )

    pin_verified = not pin_mismatches
    auto_embargo_latched = (unpatched > 0) or (not pin_verified)
    ghsa_patched_verified = pin_verified and unpatched == 0 and reintro_ok and parity_ok
    status = "CLEAR_PUBLIC_PATCHED_UPSTREAM" if (not auto_embargo_latched and pin_verified) else "EMBARGO_LATCHED"

    return {
        "schema_version": "quiche-live-audit-v1",
        "upstream_target": f"cloudflare/quiche@{pin['tag']}",
        "upstream_commit": pin["commit"],
        "checkout_present": True,
        "pinned_files_count": len(pin["file_sha256"]),
        "pin_verified": pin_verified,
        "pin_mismatches": pin_mismatches,
        "surface_checks_total": len(SURFACE_CHECKS),
        "surface_checks_passed": passed_checks,
        "unpatched_defects": unpatched,
        "auto_embargo_latched": auto_embargo_latched,
        "cve_reintro_verified": reintro_ok,
        "parity_verified": parity_ok,
        "ghsa_patched_verified": ghsa_patched_verified,
        "status": status,
        "checks": check_results,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Live upstream quiche@0.30.2 surface auditor")
    parser.add_argument("--repo", default=".")
    parser.add_argument("--write", default="")
    parser.add_argument("--pretty", action="store_true")
    args = parser.parse_args()

    rep = run_live_audit(Path(args.repo).resolve())
    txt = json.dumps(rep, indent=2 if args.pretty else None) + "\n"
    if args.write:
        Path(args.write).write_text(txt, encoding="utf-8", newline="\n")
    else:
        sys.stdout.write(txt)
    return 0 if (rep["pin_verified"] and not rep["auto_embargo_latched"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
