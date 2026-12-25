#!/usr/bin/env python3
"""Comprehensive verification & anti-drift test suite for #82 QuicheCodeCert."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts"))

import audit_live_quiche as alq  # noqa: E402
import build_comparator as bc  # noqa: E402
import run_cve_reintro as rcr  # noqa: E402
import trust_audit as ta  # noqa: E402

# Strictly public SHIPPED_ZENODO companion slugs + this repository
ALLOWED_PUBLIC_CODECERT_SLUGS = {
    "quiche-codecert",
    "libcrux-codecert",
    "wasmtime-codecert",
    "rustls-codecert",
    "iroh-codecert",
    "russh-codecert",
    "openssl-codecert",
    "curl-codecert",
}

# Split raw regex fragments so this test file itself never triggers leak greps
HOST_LEAK_RE = re.compile(
    r"(?:[A-Za-z]:[/\\](?:Us" + r"ers|Anti" + r"gravity)|App" + r"Data[/\\]Lo" + r"cal[/\\]Te" + r"mp)"
)
CODECERT_SLUG_RE = re.compile(r"\b[a-z0-9]+(?:-[a-z0-9]+)*-codecert\b")


def test_constellation_core_vendor_pin_exact() -> None:
    pin = json.loads((REPO / "artifacts/constellation_core_pin.json").read_text(encoding="utf-8"))
    vendor_path = REPO / pin["vendored_path"]
    assert vendor_path.exists()
    digest = hashlib.sha256(vendor_path.read_bytes()).hexdigest()
    assert digest == pin["sha256"]
    assert digest == "81612c0a66d0f6a78d5bf24e82d7f6deb6fae7819a8c57b4f40f1d01357256fc"
    assert pin["excluded_from_tier1_denominator"] is True


def test_upstream_pin_lf_canonical_live() -> None:
    pin = json.loads((REPO / "artifacts/upstream_pin.json").read_text(encoding="utf-8"))
    assert pin["tag"] == "0.30.2"
    assert pin["commit"] == "39247d722b59b470723cc4dad51ed2bad9f63d46"
    assert pin["license"] == "BSD-2-Clause"
    assert len(pin["files"]) == len(pin["file_sha256"]) >= 17
    qdir = REPO / pin["checkout_path"]
    if qdir.exists():
        for entry in pin["files"]:
            rel = entry["path"]
            raw = (qdir / rel).read_bytes().replace(b"\r\n", b"\n")
            sha = hashlib.sha256(raw).hexdigest()
            assert sha == entry["sha256"] == pin["file_sha256"][rel], rel


def test_dual_tcb_boundary_and_12_self_tests() -> None:
    rep = ta.audit_repository(REPO)
    assert rep["passed"] is True, rep
    assert rep["anti_goodhart_vendor_excluded"] is True
    assert rep["tier1_spec_loc"] > 0
    assert rep["tier1_ratio_pct"] <= 5.0
    assert rep["full_repo_ratio_pct"] <= rep["tier1_ratio_pct"]
    assert (
        rep["tier1_spec_loc"]
        + rep["tier2_model_loc"]
        + rep["disjoint_proof_lean_loc"]
        + rep["safe_host_loc"]
        == rep["project_owned_loc"]
    )
    assert rep["project_owned_loc"] + rep["vendored_canon_loc"] == rep["full_repo_loc"]
    assert rep["tier1_transitive_loc"] < rep["tier1_spec_loc"] + rep["tier2_model_loc"]
    assert rep["lean_forbidden_hits"] == []
    assert rep["rust_unsafe_hits"] == []
    assert rep["rust_missing_forbid_hits"] == []
    assert rep["py_forbidden_hits"] == []

    st = ta.run_self_tests()
    assert st["passed"] is True, st
    assert st["total"] == 12 and st["passed_count"] == 12
    # Direct production classifier checks
    assert rcr.classify_reintro_result(0, "WITNESS_H1_RETIRE_CID_INFINITE_LOOP", "WITNESS_H1_RETIRE_CID_INFINITE_LOOP") == (
        "FAIL_SILENT_PASS_MIRAGE",
        False,
    )
    assert rcr.classify_reintro_result(101, "error[E0425] could not compile WITNESS_H1", "WITNESS_H1") == (
        "FAIL_COMPILE_ERROR_NOT_WITNESS",
        False,
    )

    disk_tb = json.loads((REPO / "artifacts/trust_boundary_report.json").read_text(encoding="utf-8"))
    assert disk_tb["tier1_spec_loc"] == rep["tier1_spec_loc"]
    assert disk_tb["project_owned_loc"] == rep["project_owned_loc"]
    assert disk_tb["full_repo_loc"] == rep["full_repo_loc"]
    assert disk_tb["tier1_transitive_loc"] == rep["tier1_transitive_loc"]


def test_lean_axioms_zero_choice_and_zero_quot() -> None:
    va_txt = (REPO / "lean/VerifyAxioms.lean").read_text(encoding="utf-8")
    info_lines = [ln for ln in va_txt.splitlines() if ln.strip().startswith("/-- info:")]
    assert len(info_lines) == 98
    for ln in info_lines:
        assert "Classical.choice" not in ln
        assert "Quot.sound" not in ln
        assert "sorryAx" not in ln
        assert "native_decide" not in ln

    ch_txt = (REPO / "lean/Challenge.lean").read_text(encoding="utf-8")
    ch_infos = [ln for ln in ch_txt.splitlines() if ln.strip().startswith("/-- info:")]
    assert len(ch_infos) == 36
    for ln in ch_infos:
        assert "Classical.choice" not in ln
        assert "Quot.sound" not in ln
        assert "sorryAx" not in ln


def test_lowercase_neg_controls_case_sensitive_ntfs() -> None:
    neg_dir = REPO / "lean/neg"
    all_neg = sorted(p.name for p in neg_dir.glob("*.lean"))
    assert len(all_neg) == 8
    assert [n for n in all_neg if n.startswith("Neg")] == []
    assert all(n.startswith("neg_") for n in all_neg)


def test_comparator_mirror_and_hash_parity() -> None:
    fresh = bc.build_comparator(REPO)
    root_c = json.loads((REPO / "comparator.json").read_text(encoding="utf-8"))
    mir_c = json.loads((REPO / "comparator/quiche.json").read_text(encoding="utf-8"))
    assert root_c == mir_c == fresh
    assert root_c["permitted_axioms"] == ["propext"]
    assert root_c["solution_module"] == "QuicheCodeCert"
    assert len(root_c["theorem_names"]) == 36


def test_bug_injection_8_way_parity_and_git_apply_check() -> None:
    spec = json.loads((REPO / "artifacts/cve_reintro_spec.json").read_text(encoding="utf-8"))
    export = json.loads((REPO / "artifacts/hf_bug_injection_export.json").read_text(encoding="utf-8"))
    reintro = json.loads((REPO / "artifacts/rc_cve_reintro_receipt.json").read_text(encoding="utf-8"))

    assert len(spec["cases"]) == 8
    assert export["total_rows"] == 8
    assert reintro["total_cases"] == 8 and reintro["passed_cases"] == 8
    assert reintro["live_repo_unchanged"] is True

    qdir = REPO / "third_party/quiche"
    for case, row, rcase in zip(spec["cases"], export["rows"], reintro["cases"]):
        cid = case["case_id"]
        assert cid == row["bug_id"] == row["case_id"] == rcase["case_id"]
        assert case["expected_witness_token"] == row["witness_token"] and case["expected_witness_token"] in rcase["matched_tokens"]
        assert rcase["verdict"] == "PASS_BUG_CAUGHT"
        pfile = REPO / case["patch"]
        pbytes = pfile.read_bytes()
        assert b"\r\n" not in pbytes
        sha = hashlib.sha256(pbytes).hexdigest()
        diff_sha = hashlib.sha256(row["patch_diff"].encode("utf-8")).hexdigest()
        assert sha == case["patch_sha256"] == row["patch_sha256"] == diff_sha
        if qdir.exists():
            chk = subprocess.run(
                ["git", "apply", "--check", str(pfile)],
                cwd=str(qdir),
                capture_output=True,
                text=True,
            )
            assert chk.returncode == 0, f"{cid}: {chk.stderr}"


def test_golden_vectors_160_locked_across_docs_and_parity() -> None:
    gv = json.loads((REPO / "artifacts/golden_vectors.json").read_text(encoding="utf-8"))
    pr = json.loads((REPO / "artifacts/rust_parity_receipt.json").read_text(encoding="utf-8"))
    assert gv["total_vectors"] == 160
    assert gv["accept_vectors"] == 80 and gv["reject_vectors"] == 80
    assert pr["total_vectors"] == pr["checked_vectors"] == pr["matched_vectors"] == 160
    assert pr["mismatches"] == []
    assert pr["agreement_rate"] == 1.0 and pr["pearson_r"] == 1.0
    assert pr["status"] == "PASS_EXACT_PARITY"
    assert pr["zero_day_embargo_triggered"] is False

    for doc_rel in ("README.md", "llms.txt", "docs/REPORT.md", "formalization.yaml"):
        txt = (REPO / doc_rel).read_text(encoding="utf-8")
        assert "160" in txt, f"{doc_rel} missing locked total_vectors=160"


def test_live_audit_and_synthetic_embargo_latches() -> None:
    # 1. Live audit on real repo
    if (REPO / "third_party/quiche").exists():
        rep = alq.run_live_audit(REPO)
        assert rep["status"] == "CLEAR_PUBLIC_PATCHED_UPSTREAM"
        assert rep["auto_embargo_latched"] is False
        assert rep["unpatched_defects"] == 0
        assert rep["pin_verified"] is True

    # 2. Missing checkout fails closed with auto_embargo_latched=True
    with tempfile.TemporaryDirectory() as td:
        r = Path(td)
        (r / "artifacts").mkdir()
        (r / "artifacts/upstream_pin.json").write_text(
            (REPO / "artifacts/upstream_pin.json").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        miss = alq.run_live_audit(r)
        assert miss["checkout_present"] is False
        assert miss["auto_embargo_latched"] is True
        assert miss["status"] == "FAIL_MISSING_UPSTREAM_CHECKOUT"

    # 3. Synthetic unpatched defect triggers auto_embargo_latched=True
    with tempfile.TemporaryDirectory() as td:
        r = Path(td)
        (r / "artifacts").mkdir()
        pin = json.loads((REPO / "artifacts/upstream_pin.json").read_text(encoding="utf-8"))
        for rel in pin["file_sha256"]:
            fp = r / "third_party/quiche" / rel
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_text("// synthetic broken file\n", encoding="utf-8")
        # Rewrite pins to match synthetic files so pin_verified=True while surface checks fail
        for rel in list(pin["file_sha256"]):
            fp = r / "third_party/quiche" / rel
            pin["file_sha256"][rel] = hashlib.sha256(fp.read_bytes()).hexdigest()
        (r / "artifacts/upstream_pin.json").write_text(json.dumps(pin), encoding="utf-8")
        bad = alq.run_live_audit(r)
        assert bad["unpatched_defects"] == len(alq.SURFACE_CHECKS)
        assert bad["auto_embargo_latched"] is True
        assert bad["status"] == "EMBARGO_LATCHED"


def test_report_theorem_names_and_per_module_axioms_locked() -> None:
    va_txt = (REPO / "lean/VerifyAxioms.lean").read_text(encoding="utf-8")
    pinned = set(re.findall(r"^#print\s+axioms\s+([A-Za-z0-9_.']+)\s*$", va_txt, re.M))
    assert len(pinned) == 98

    report_txt = (REPO / "docs/REPORT.md").read_text(encoding="utf-8")
    cited = set(re.findall(r"`(QuicheCodeCert\.[A-Za-z0-9_.']+)`", report_txt))
    # Every cited fully-qualified theorem name in REPORT.md must exist in VerifyAxioms.lean
    # (allow module names without a theorem suffix if they match a .lean file path)
    lean_ns = {n.rsplit(".", 1)[0] for n in pinned} | {
        ".".join(p.relative_to(REPO / "lean").with_suffix("").parts)
        for p in (REPO / "lean/QuicheCodeCert").rglob("*.lean")
    }
    for name in cited:
        if name in lean_ns:
            continue
        assert name in pinned, f"REPORT.md cites unpinned Lean symbol: {name}"


def test_verify_all_report_deterministic_no_volatile_fields() -> None:
    vr_path = REPO / "artifacts/verify_all_report.json"
    if vr_path.exists():
        vr = json.loads(vr_path.read_text(encoding="utf-8"))
        assert "elapsed_sec" not in vr
        assert "duration_sec" not in vr
        assert vr["passed"] is True


def test_ux_budgets_lf_hygiene_and_zero_path_or_slug_leaks() -> None:
    llms = (REPO / "llms.txt").read_bytes()
    agents = (REPO / "AGENTS.md").read_bytes()
    assert len(llms) <= 2560, f"llms.txt too large: {len(llms)} B"
    assert len(agents) <= 2048, f"AGENTS.md too large: {len(agents)} B"

    # Harbor seeds strictly disjoint from BugInjection files and have ghsa_id=null
    seeds = json.loads((REPO / "artifacts/codecert_bench_seeds.json").read_text(encoding="utf-8"))
    for s in seeds["seeds"]:
        assert s["ghsa_id"] is None and isinstance(s.get("description"), str) and bool(s["description"].strip())

    # Scan tracked/owned text files for CRLF, host path leaks, and disallowed -codecert slugs
    skip = {".git", ".lake", "third_party", "target", "__pycache__", ".pytest_cache", ".ruff_cache", ".venv"}
    for p in sorted(REPO.rglob("*")):
        if not p.is_file():
            continue
        if any(part in skip for part in p.relative_to(REPO).parts):
            continue
        raw = p.read_bytes()
        assert b"\r\n" not in raw, f"CRLF detected in {p.relative_to(REPO)}"
        if p.suffix in {".md", ".json", ".yaml", ".yml", ".toml", ".py", ".rs", ".lean", ".txt", ".cff", ".svg"}:
            txt = raw.decode("utf-8")
            assert not HOST_LEAK_RE.search(txt), f"Host path leak in {p.relative_to(REPO)}"
            for slug in set(CODECERT_SLUG_RE.findall(txt)):
                assert slug in ALLOWED_PUBLIC_CODECERT_SLUGS, (
                    f"Disallowed codecert slug {slug!r} in {p.relative_to(REPO)}"
                )
