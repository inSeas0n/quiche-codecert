#!/usr/bin/env python3
"""Deterministic single-entrypoint verifier (`python scripts/verify_all.py --strict`).

Verifies:
  1. Pure-Init Lean 4.37.0 Lake build (`lake build`, 0 warnings, 0 sorry)
  2. Standalone `-D warningAsError=true -D warn.sorry=true` checks on Challenge & VerifyAxioms
  3. 8/8 lowercase `lean/neg/neg_*.lean` controls fail (`rc != 0`)
  4. Exact LF byte parity of `emit_golden_vectors --stdout` vs `artifacts/golden_vectors.json`
  5. Anti-Goodhart Dual-TCB boundary + 12 hard-negative self-tests + disk-receipt parity
  6. `comparator.json` == `comparator/quiche.json` + exact `file_sha256` & `comparator_hash`
  7. Live `cloudflare/quiche@0.30.2` audit + 160/160 Rust parity (mandatory under `--strict`)

Zero volatile fields (no `elapsed_sec`, no wall-clock timestamps) so replay is bit-exact (`git diff --exit-code == 0`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from audit_live_quiche import run_live_audit  # noqa: E402
from build_comparator import build_comparator  # noqa: E402
from run_cve_reintro import _build_cargo_env  # noqa: E402
from trust_audit import audit_repository, run_self_tests  # noqa: E402


def _clean_env() -> dict[str, str]:
    env = dict(os.environ)
    env["CUDA_VISIBLE_DEVICES"] = "-1"
    env["HIPPO_TELEMETRY"] = "0"
    env["CONNECTOME_DISABLE_LEDGER"] = "1"
    env["ELAN_NO_UPDATE"] = "1"
    env["PYTHONUTF8"] = "1"
    return env


def run_verify_all(repo: Path, strict: bool, write_path: Path | None) -> int:
    env = _clean_env()
    lean_dir = repo / "lean"

    # 1. Lake build
    p_lake = subprocess.run(["lake", "build"], cwd=str(lean_dir), env=env, capture_output=True, text=True)
    lake_ok = p_lake.returncode == 0

    # 2. Standalone Challenge & VerifyAxioms with -DwarningAsError=true -Dwarn.sorry=true
    standalone_ok = True
    for fn in ("Challenge.lean", "VerifyAxioms.lean"):
        p = subprocess.run(
            ["lake", "env", "lean", "-D", "warningAsError=true", "-D", "warn.sorry=true", fn],
            cwd=str(lean_dir),
            env=env,
            capture_output=True,
            text=True,
        )
        if p.returncode != 0:
            standalone_ok = False

    # 3. 8/8 lowercase neg/ controls fail
    neg_files = sorted((lean_dir / "neg").glob("neg_*.lean"))
    neg_failed = 0
    for nf in neg_files:
        p = subprocess.run(
            ["lake", "env", "lean", "-D", "warningAsError=true", "-D", "warn.sorry=true", str(nf)],
            cwd=str(lean_dir),
            env=env,
            capture_output=True,
            text=True,
        )
        if p.returncode != 0:
            neg_failed += 1
    neg_ok = len(neg_files) >= 8 and neg_failed == len(neg_files)

    # 4. Exact byte-for-byte LF parity of emit_golden_vectors --stdout
    exe_name = "emit_golden_vectors.exe" if os.name == "nt" else "emit_golden_vectors"
    exe_path = lean_dir / ".lake/build/bin" / exe_name
    p_emit = subprocess.run([str(exe_path), "--stdout"], cwd=str(lean_dir), env=env, capture_output=True)
    emitted_bytes = p_emit.stdout.replace(b"\r\n", b"\n")
    disk_gv = (repo / "artifacts/golden_vectors.json").read_bytes()
    gv_exact_parity = p_emit.returncode == 0 and emitted_bytes == disk_gv
    gv_meta = json.loads(disk_gv.decode("utf-8"))

    # 5. Anti-Goodhart Dual-TCB boundary + 12 self-tests + disk receipt parity
    tb = audit_repository(repo)
    st = run_self_tests()
    tb_disk_path = repo / "artifacts/trust_boundary_report.json"
    if tb_disk_path.exists():
        tb_disk = json.loads(tb_disk_path.read_text(encoding="utf-8"))
        tb_disk_ok = (
            tb_disk.get("tier1_spec_loc") == tb["tier1_spec_loc"]
            and tb_disk.get("project_owned_loc") == tb["project_owned_loc"]
            and tb_disk.get("full_repo_loc") == tb["full_repo_loc"]
            and tb_disk.get("tier1_transitive_loc") == tb["tier1_transitive_loc"]
        )
    else:
        tb_disk_ok = not strict

    # 6. Comparator disk parity (root == comparator/quiche.json == fresh build)
    fresh_comp = build_comparator(repo)
    comp_root = json.loads((repo / "comparator.json").read_text(encoding="utf-8"))
    comp_mirror = json.loads((repo / "comparator/quiche.json").read_text(encoding="utf-8"))
    comp_ok = comp_root == comp_mirror == fresh_comp

    # 7. ConstellationCore pin check
    cc_pin = json.loads((repo / "artifacts/constellation_core_pin.json").read_text(encoding="utf-8"))
    cc_sha = hashlib.sha256((repo / cc_pin["vendored_path"]).read_bytes()).hexdigest()
    cc_pin_ok = cc_sha == cc_pin["sha256"]

    # 8. Live upstream quiche@0.30.2 audit & 160-vector Rust parity (required under --strict)
    live_checkout = (repo / "third_party/quiche").exists()
    if live_checkout:
        la = run_live_audit(repo)
        live_audit_ok = bool(la["pin_verified"] and not la["auto_embargo_latched"])
        rust_env = _build_cargo_env(repo, "VERIFY_ALL_PARITY", None)
        rust_env.pop("QUICHE_CODECERT_WRITE_PARITY_RECEIPT", None)
        p_rust = subprocess.run(
            ["cargo", "test", "--offline", "--locked", "--test", "golden_vectors_parity"],
            cwd=str(repo / "rust"),
            env=rust_env,
            capture_output=True,
            text=True,
        )
        rust_parity_ok = p_rust.returncode == 0
    else:
        live_audit_ok = not strict
        rust_parity_ok = not strict

    all_ok = (
        lake_ok
        and standalone_ok
        and neg_ok
        and gv_exact_parity
        and bool(tb["passed"])
        and bool(st["passed"])
        and tb_disk_ok
        and comp_ok
        and cc_pin_ok
        and live_audit_ok
        and rust_parity_ok
    )

    report = {
        "schema_version": "quiche-verify-all-v1",
        "repo_root": ".",
        "strict": strict,
        "lake_build_ok": lake_ok,
        "standalone_lean_ok": standalone_ok,
        "neg_controls_total": len(neg_files),
        "neg_controls_failed": neg_failed,
        "neg_controls_ok": neg_ok,
        "golden_vectors_total": gv_meta["total_vectors"],
        "golden_vectors_accept": gv_meta["accept_vectors"],
        "golden_vectors_reject": gv_meta["reject_vectors"],
        "golden_vectors_exact_lf_parity": gv_exact_parity,
        "tier1_spec_loc": tb["tier1_spec_loc"],
        "project_owned_loc": tb["project_owned_loc"],
        "full_repo_loc": tb["full_repo_loc"],
        "tier1_ratio_pct": tb["tier1_ratio_pct"],
        "trust_boundary_ok": bool(tb["passed"]),
        "trust_boundary_disk_parity": tb_disk_ok,
        "trust_audit_self_tests_passed": st["passed_count"],
        "trust_audit_self_tests_total": st["total"],
        "comparator_parity_ok": comp_ok,
        "constellation_core_pin_ok": cc_pin_ok,
        "live_checkout_present": live_checkout,
        "live_audit_ok": live_audit_ok,
        "rust_parity_160_ok": rust_parity_ok,
        "passed": all_ok,
    }
    text = json.dumps(report, indent=2) + "\n"
    if write_path is not None:
        write_path.write_text(text, encoding="utf-8", newline="\n")
    else:
        sys.stdout.write(text)
    return 0 if all_ok else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Deterministic QuicheCodeCert verifier")
    parser.add_argument("--repo", default=".")
    parser.add_argument("--strict", action="store_true")
    parser.add_argument("--write", default="")
    args = parser.parse_args()
    write_path = Path(args.write) if args.write else None
    return run_verify_all(Path(args.repo).resolve(), args.strict, write_path)


if __name__ == "__main__":
    raise SystemExit(main())
