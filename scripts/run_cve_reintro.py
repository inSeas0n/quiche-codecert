#!/usr/bin/env python3
"""Isolated TemporaryDirectory() CVE-reintroduction runner for QuicheCodeCert.

Runs clean baseline and all 8 historical/mutant cases (H1-H6, M1-M2) strictly
inside disposable TemporaryDirectory() copies so the live checkout and
read-only `third_party/quiche/` are never mutated (`live_repo_unchanged == true`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

CASE_TO_TEST: dict[str, str] = {
    "H1": "witness_h1_retire_cid_infinite_loop",
    "H2": "witness_h2_path_event_queue_unbounded",
    "H3": "witness_h3_h3_dgram_flow_map_unbounded",
    "H4": "witness_h4_h3_qpack_field_budget_bypass",
    "H5": "witness_h5_optimistic_ack_cwnd_inflation",
    "H6": "witness_h6_cid_iter_ffi_uaf",
    "M1": "witness_m1_active_cid_limit_bypass",
    "M2": "witness_m2_h3_headers_early_limit_bypass",
}

MSVC_VCVARS_CANDIDATES = [
    r"C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat",
    r"C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat",
    r"C:\Program Files\Microsoft Visual Studio\2022\Enterprise\VC\Auxiliary\Build\vcvars64.bat",
    r"C:\Program Files\Microsoft Visual Studio\2022\Professional\VC\Auxiliary\Build\vcvars64.bat",
]


def classify_reintro_result(rc: int, combined: str, expected_token: str) -> tuple[str, bool]:
    """Fail-closed classifier shared by production runner and trust_audit self-tests."""
    if rc == 0:
        return ("FAIL_SILENT_PASS_MIRAGE", False)
    if (
        "COMPILE_ERROR_NOT_WITNESS" in combined
        or "could not compile" in combined
        or "error[E" in combined
    ):
        return ("FAIL_COMPILE_ERROR_NOT_WITNESS", False)
    has_runtime_fail = (
        "test result: FAILED" in combined
        or "panicked at" in combined
        or "infinite loop triggered" in combined
    )
    if expected_token and expected_token in combined and has_runtime_fail:
        return ("PASS_BUG_CAUGHT", True)
    return ("FAIL_MISSING_WITNESS_TOKEN", False)


def _load_msvc_env(base_env: dict[str, str]) -> dict[str, str]:
    if os.name != "nt":
        return base_env
    if shutil.which("cl.exe", path=base_env.get("PATH", "")):
        return base_env
    for bat in MSVC_VCVARS_CANDIDATES:
        if Path(bat).exists():
            cmd = f'call "{bat}" >nul && set'
            proc = subprocess.run(
                ["cmd.exe", "/d", "/c", cmd],
                capture_output=True,
                text=True,
                env=base_env,
            )
            if proc.returncode == 0:
                merged = dict(base_env)
                for line in proc.stdout.splitlines():
                    if "=" in line:
                        k, v = line.split("=", 1)
                        merged[k] = v
                return merged
    return base_env


def _resolve_bssl_dir(repo_dir: Path) -> Path:
    env_dir = os.environ.get("QUICHE_CODECERT_BSSL_DIR")
    if env_dir and Path(env_dir).exists():
        return Path(env_dir).resolve()
    local = repo_dir / "third_party/boringssl_build"
    if local.exists():
        return local.resolve()
    # Inside rc trust-audit TempDir copy, boringssl_build may be excluded via copy_ignore;
    # resolve from the caller's repo via env or known fallback.
    src_repo = os.environ.get("QUICHE_CODECERT_LIVE_ROOT")
    if src_repo:
        cand = Path(src_repo) / "third_party/boringssl_build"
        if cand.exists():
            return cand.resolve()
    # Fallback: resolve sibling boringssl_build next to the script's original repo if any
    script_cand = Path(__file__).resolve().parent.parent / "third_party/boringssl_build"
    if script_cand.exists():
        return script_cand.resolve()
    return local


def _build_cargo_env(repo_dir: Path, case_id: str, shared_target: Path | None) -> dict[str, str]:
    env = _load_msvc_env(dict(os.environ))
    env["CUDA_VISIBLE_DEVICES"] = "-1"
    env["HIPPO_TELEMETRY"] = "0"
    env["CONNECTOME_DISABLE_LEDGER"] = "1"
    env["ELAN_NO_UPDATE"] = "1"
    env["PYTHONUTF8"] = "1"
    env["RUSTC_WRAPPER"] = ""
    env["QUICHE_CODECERT_REBUILD_NONCE"] = f"{case_id}:{repo_dir.resolve()}"

    bssl_dir = _resolve_bssl_dir(repo_dir)
    if bssl_dir.exists():
        env["QUICHE_CODECERT_BSSL_DIR"] = str(bssl_dir)
        link_flags = f"-L native={bssl_dir} -l static=ssl -l static=crypto"
        extra_link = " -l advapi32 -C link-arg=/IGNORE:4099" if os.name == "nt" else " -l dylib=stdc++"
        link_flags += extra_link
        env["RUSTFLAGS"] = link_flags

    if shared_target is not None:
        env["CARGO_TARGET_DIR"] = str(shared_target)
        env["QUICHE_CODECERT_LIBTEST_TARGET_DIR"] = str(shared_target / "quiche_libtest")
    return env


def _run_witness_test(
    repo_dir: Path,
    case_id: str,
    test_name: str | None,
    shared_target: Path | None,
    timeout_sec: int = 240,
) -> tuple[int, str]:
    rust_dir = repo_dir / "rust"
    env = _build_cargo_env(repo_dir, case_id, shared_target)

    # Clean ONLY quiche + harness packages in shared target so mutated TempDir sources
    # always recompile fresh while keeping external crates warm-cached.
    if shared_target is not None:
        for pkg in ("quiche", "quiche-codecert-ffi-shim", "quiche-codecert-harness"):
            subprocess.run(
                ["cargo", "clean", "--offline", "-p", pkg],
                cwd=str(rust_dir),
                env=env,
                capture_output=True,
                text=True,
            )

    cmd = ["cargo", "test", "--offline", "--locked", "--test", "bug_injection_witnesses"]
    if test_name:
        cmd.append(test_name)
    cmd.extend(["--", "--test-threads=1", "--nocapture"])

    proc = subprocess.run(
        cmd,
        cwd=str(rust_dir),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout_sec,
    )
    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    return proc.returncode, combined


def _snapshot_tree_mtimes(root: Path) -> dict[str, tuple[int, int]]:
    snap: dict[str, tuple[int, int]] = {}
    skip = {".git", ".lake", "target", "__pycache__", ".pytest_cache", ".ruff_cache"}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in skip]
        for fn in filenames:
            p = Path(dirpath) / fn
            try:
                st = p.stat()
                snap[str(p.relative_to(root))] = (st.st_size, st.st_mtime_ns)
            except OSError:
                pass
    return snap


def _copy_repo_to_temp(repo_root: Path, dst: Path, copy_ignore: list[str]) -> None:
    ignore_set = set(copy_ignore)

    def _ignore(_src: str, names: list[str]) -> list[str]:
        return [n for n in names if n in ignore_set]

    shutil.copytree(repo_root, dst, ignore=_ignore)


def run_verify_case(repo_dir: Path, case_id: str) -> int:
    """Entrypoint invoked inside an already-patched TempDir by `rc trust-audit cve-reintro`."""
    if case_id not in CASE_TO_TEST:
        print(f"unknown case_id: {case_id}", file=sys.stderr)
        return 2
    shared = os.environ.get("QUICHE_CODECERT_SHARED_TARGET_DIR")
    shared_path = Path(shared).resolve() if shared else None
    rc, combined = _run_witness_test(repo_dir, case_id, CASE_TO_TEST[case_id], shared_path)
    sys.stdout.write(combined)
    sys.stdout.flush()
    return rc


def run_all_isolated(repo_root: Path, write_path: Path | None, pretty: bool) -> int:
    spec_path = repo_root / "artifacts/cve_reintro_spec.json"
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    copy_ignore = spec.get("copy_ignore", [".git", ".lake", "target", "__pycache__", "boringssl_build"])

    before_snap = _snapshot_tree_mtimes(repo_root)
    bssl_dir = _resolve_bssl_dir(repo_root)
    os.environ["QUICHE_CODECERT_BSSL_DIR"] = str(bssl_dir)
    os.environ["QUICHE_CODECERT_LIVE_ROOT"] = str(repo_root.resolve())

    # Shared Cargo target inside a disposable TempDir (cleaned up at exit; 0 live repo writes).
    with tempfile.TemporaryDirectory(prefix="quiche_cc_shared_target_") as shared_str:
        shared_target = Path(shared_str)
        # Warm crates.io rlibs once cleanly inside an unpatched TempDir baseline run.
        with tempfile.TemporaryDirectory(prefix="quiche_cc_clean_base_") as clean_str:
            clean_repo = Path(clean_str) / "repo"
            _copy_repo_to_temp(repo_root, clean_repo, copy_ignore)
            base_rc, base_out = _run_witness_test(
                clean_repo, "CLEAN_BASELINE", None, shared_target
            )
            clean_baseline_passed = base_rc == 0 and "test result: ok." in base_out

        case_results = []
        for case in spec["cases"]:
            cid = case["case_id"]
            token = case["expected_witness_token"]
            patch_path = repo_root / case["patch"]
            actual_sha = hashlib.sha256(patch_path.read_bytes()).hexdigest()
            assert actual_sha == case["patch_sha256"], f"{cid}: patch sha256 mismatch"

            with tempfile.TemporaryDirectory(prefix=f"quiche_cc_{cid}_") as case_str:
                case_repo = Path(case_str) / "repo"
                _copy_repo_to_temp(repo_root, case_repo, copy_ignore)
                patch_cwd = case_repo / case.get("patch_cwd", "third_party/quiche")
                ap = subprocess.run(
                    ["git", "apply", str(patch_path.resolve())],
                    cwd=str(patch_cwd),
                    capture_output=True,
                    text=True,
                )
                if ap.returncode != 0:
                    verdict, ok = "FAIL_PATCH_APPLY", False
                    rc = ap.returncode
                else:
                    rc, combined = _run_witness_test(
                        case_repo, cid, CASE_TO_TEST[cid], shared_target
                    )
                    verdict, ok = classify_reintro_result(rc, combined, token)

                case_results.append({
                    "case_id": cid,
                    "advisory_id": case["advisory_id"],
                    "ghsa_id": case.get("ghsa_id"),
                    "patch": case["patch"],
                    "patch_sha256": actual_sha,
                    "expected_witness_token": token,
                    "exit_code": rc,
                    "verdict": verdict,
                    "passed": ok,
                })

    after_snap = _snapshot_tree_mtimes(repo_root)
    live_repo_unchanged = before_snap == after_snap
    caught = sum(1 for r in case_results if r["verdict"] == "PASS_BUG_CAUGHT")
    all_ok = clean_baseline_passed and caught == len(case_results) and live_repo_unchanged

    receipt = {
        "schema_version": "quiche-cve-reintro-receipt-v1",
        "repo_root": ".",
        "upstream_target": "cloudflare/quiche@0.30.2",
        "upstream_commit": spec["upstream_commit"],
        "clean_baseline_passed": clean_baseline_passed,
        "cases_total": len(case_results),
        "cases_caught": caught,
        "live_repo_unchanged": live_repo_unchanged,
        "passed": all_ok,
        "cases": case_results,
    }
    text = json.dumps(receipt, indent=2 if pretty else None) + "\n"
    if write_path is not None:
        write_path.write_text(text, encoding="utf-8", newline="\n")
    else:
        sys.stdout.write(text)
    return 0 if all_ok else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="QuicheCodeCert isolated TempDir CVE-reintro runner")
    parser.add_argument("--repo", default=".", help="Repository root")
    parser.add_argument("--verify-case", default="", help="Run single case inside current (patched) repo")
    parser.add_argument("--write", default="", help="Optional output JSON path")
    parser.add_argument("--pretty", action="store_true", help="Pretty-print JSON output")
    args = parser.parse_args()

    repo = Path(args.repo).resolve()
    if args.verify_case:
        return run_verify_case(repo, args.verify_case)
    write_path = Path(args.write) if args.write else None
    return run_all_isolated(repo, write_path, args.pretty)


if __name__ == "__main__":
    raise SystemExit(main())
