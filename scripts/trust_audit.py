#!/usr/bin/env python3
"""Hardened Anti-Goodhart Dual-TCB & static soundness auditor for QuicheCodeCert.

Enforces:
  - 4-strata project-owned Dual-TCB (`Tier-1 <= 5.0%` strictly excluding vendored canon)
    plus 5-strata inclusive full-repo accounting (`+ lean/Vendor/ConstellationCoreSingle.lean`)
  - String-literal-aware Lean, Rust, and Python (`tokenize`) scanners (zero file exemptions)
  - `#![forbid(unsafe_code)]` + `0 unsafe` across all safe Rust modules (explicitly scoping
    `rust/ffi_shim/src/lib.rs` as the documented C-FFI ABI test shim)
  - 12 hard-negative `--self-test` checks invoking production scanners & `classify_reintro_result`
"""

from __future__ import annotations

import argparse
import io
import json
import re
import sys
import tempfile
import tokenize
from typing import Any
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from run_cve_reintro import classify_reintro_result  # noqa: E402

VENDOR_REL = "lean/Vendor/ConstellationCoreSingle.lean"
TIER1_REL = "lean/QuicheCodeCert/Spec/SecuritySpec.lean"
SCOPED_FFI_SHIM_RELS = {"rust/ffi_shim/src/lib.rs"}

LEAN_FORBIDDEN_RE = re.compile(r"\b(?:sorry|admit|axiom|native_decide)\b")
RUST_UNSAFE_RE = re.compile(
    r'\bunsafe\s*(?:\{|fn\b|async\s+fn\b|const\s+fn\b|extern\b|impl\b|trait\b)'
    r'|#\[unsafe\s*\(|\bextern\s+"',
)
RUST_FORBID_UNSAFE_RE = re.compile(r"#!\[\s*forbid\s*\(\s*unsafe_code\s*\)\s*\]")
PY_FORBIDDEN_NAMES = {"eval", "exec", "__import__"}

SKIP_DIRS = {
    ".git",
    ".lake",
    "third_party",
    "neg",
    "target",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    ".venv",
}

RUST_CHAR_RE = re.compile(
    r"'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]{1,6}\}|[^\n\r])|[^'\\\n\r])'"
)
LEAN_CHAR_RE = re.compile(
    r"'(?:\\(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|[^\n\r])|[^'\\\n\r])'"
)


def strip_lean_comments_and_strings(src: str, *, mask_strings: bool = True) -> str:
    """Strip Lean `--` and nested `/- ... -/` comments while preserving string/char boundaries."""
    out: list[str] = []
    n = len(src)
    i = 0
    while i < n:
        ch = src[i]
        # Line comment `--`
        if ch == "-" and i + 1 < n and src[i + 1] == "-":
            while i < n and src[i] != "\n":
                i += 1
            continue
        # Nested block comment `/- ... -/`
        if ch == "/" and i + 1 < n and src[i + 1] == "-":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "-":
                    depth += 1
                    i += 2
                elif src[i] == "-" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if src[i] == "\n":
                        out.append("\n")
                    i += 1
            continue
        # Double-quoted string literal
        if ch == '"':
            start = i
            i += 1
            while i < n:
                if src[i] == "\\" and i + 1 < n:
                    i += 2
                elif src[i] == '"':
                    i += 1
                    break
                else:
                    i += 1
            lit = src[start:i]
            if mask_strings:
                out.append('"' + "".join("\n" if c == "\n" else " " for c in lit[1:-1]) + '"')
            else:
                out.append(lit)
            continue
        # Single-line Lean char literal ONLY when not preceded by an ident char (keeps `s'` safe)
        if ch == "'" and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] in "_'")):
            m = LEAN_CHAR_RE.match(src, i)
            if m:
                out.append("' '" if mask_strings else m.group(0))
                i = m.end()
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def strip_rust_comments_and_mask_literals(src: str, *, mask_strings: bool = True) -> str:
    """Strip Rust `//` and nested `/* ... */` comments while lexing strings, raw strings, and chars."""
    out: list[str] = []
    n = len(src)
    i = 0
    while i < n:
        ch = src[i]
        # Raw strings `r#*"..."#*` / `br#*"..."#*`
        if ch in ("r", "b"):
            m_raw = re.match(r'(?:br|r)(#*)"', src[i:])
            if m_raw and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")):
                hashes = m_raw.group(1)
                close_seq = '"' + hashes
                start = i
                i += m_raw.end()
                end_pos = src.find(close_seq, i)
                if end_pos == -1:
                    end_pos = n
                else:
                    end_pos += len(close_seq)
                lit = src[start:end_pos]
                if mask_strings:
                    out.append('"' + "".join("\n" if c == "\n" else " " for c in lit) + '"')
                else:
                    out.append(lit)
                i = end_pos
                continue
        # Line comment `//`
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            while i < n and src[i] != "\n":
                i += 1
            continue
        # Nested block comment `/* ... */`
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1
                    i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if src[i] == "\n":
                        out.append("\n")
                    i += 1
            continue
        # Normal / byte string literal `"..."`
        if ch == '"':
            start = i
            i += 1
            while i < n:
                if src[i] == "\\" and i + 1 < n:
                    i += 2
                elif src[i] == '"':
                    i += 1
                    break
                else:
                    i += 1
            lit = src[start:i]
            if mask_strings:
                out.append('"' + "".join("\n" if c == "\n" else " " for c in lit[1:-1]) + '"')
            else:
                out.append(lit)
            continue
        # Exact char literal (keeps lifetimes `'a`, `'static` intact)
        if ch == "'":
            m_ch = RUST_CHAR_RE.match(src, i)
            if m_ch:
                out.append("' '" if mask_strings else m_ch.group(0))
                i = m_ch.end()
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def scan_python_source(src: str) -> tuple[int, list[str]]:
    """Tokenize Python cleanly: count non-comment/non-docstring code lines and detect forbidden calls."""
    code_lines: set[int] = set()
    forbidden: list[str] = []
    tokens = list(tokenize.generate_tokens(io.StringIO(src).readline))
    prev_tok_type = tokenize.INDENT
    for idx, tok in enumerate(tokens):
        ttype, tstr, (srow, _), _, _ = tok
        if ttype in (
            tokenize.COMMENT,
            tokenize.NL,
            tokenize.NEWLINE,
            tokenize.INDENT,
            tokenize.DEDENT,
            tokenize.ENDMARKER,
            tokenize.ENCODING,
        ):
            prev_tok_type = ttype
            continue
        if ttype == tokenize.STRING and prev_tok_type in (
            tokenize.INDENT,
            tokenize.NEWLINE,
            tokenize.NL,
            tokenize.ENCODING,
        ):
            prev_tok_type = ttype
            continue
        code_lines.add(srow)
        if ttype == tokenize.NAME and tstr in PY_FORBIDDEN_NAMES:
            # Confirm call syntax `name(` (skip attribute `.eval`)
            is_attr = idx > 0 and tokens[idx - 1].string == "."
            is_call = idx + 1 < len(tokens) and tokens[idx + 1].string == "("
            if not is_attr and is_call:
                forbidden.append(f"L{srow}:{tstr}()")
        prev_tok_type = ttype
    return len(code_lines), forbidden


def count_nonempty_lines(text: str) -> int:
    return sum(1 for ln in text.splitlines() if ln.strip())


def audit_repository(repo: Path) -> dict[str, Any]:
    per_file: list[dict[str, object]] = []
    tier1_spec_loc = 0
    tier2_model_loc = 0
    verified_lean_loc = 0
    vendored_canon_loc = 0
    safe_host_loc = 0
    scoped_ffi_shim_loc = 0

    lean_forbidden_hits: list[str] = []
    rust_unsafe_hits: list[str] = []
    rust_missing_forbid_hits: list[str] = []
    py_forbidden_hits: list[str] = []

    for path in sorted(repo.rglob("*")):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(repo).parts
        if any(p in SKIP_DIRS for p in rel_parts):
            continue
        rel = "/".join(rel_parts)
        suf = path.suffix
        if suf not in (".lean", ".rs", ".py"):
            continue
        raw = path.read_text(encoding="utf-8")

        if suf == ".lean":
            stripped = strip_lean_comments_and_strings(raw, mask_strings=True)
            loc = count_nonempty_lines(stripped)
            # Zero file exemptions: scan EVERY Lean file (Tier-1, Tier-2, Proofs, Vendor)
            for ln_no, ln in enumerate(stripped.splitlines(), 1):
                m = LEAN_FORBIDDEN_RE.search(ln)
                if m:
                    lean_forbidden_hits.append(f"{rel}:L{ln_no}:{m.group(0)}")
            if rel == VENDOR_REL:
                stratum = "vendored_canon"
                vendored_canon_loc += loc
            elif rel == TIER1_REL:
                stratum = "tier1_security_spec"
                tier1_spec_loc += loc
            elif rel.startswith("lean/QuicheCodeCert/Spec/"):
                stratum = "tier2_model"
                tier2_model_loc += loc
                verified_lean_loc += loc
            else:
                stratum = "disjoint_lean_proofs"
                verified_lean_loc += loc
            per_file.append({"path": rel, "lang": "lean", "stratum": stratum, "loc": loc})

        elif suf == ".rs":
            stripped = strip_rust_comments_and_mask_literals(raw, mask_strings=True)
            loc = count_nonempty_lines(stripped)
            is_scoped_ffi = rel in SCOPED_FFI_SHIM_RELS
            has_forbid = bool(RUST_FORBID_UNSAFE_RE.search(stripped))
            unsafe_matches = RUST_UNSAFE_RE.findall(stripped)
            if is_scoped_ffi:
                stratum = "safe_host_rust_scoped_ffi"
                scoped_ffi_shim_loc += loc
                safe_host_loc += loc
            else:
                stratum = "safe_host_rust"
                safe_host_loc += loc
                if not has_forbid:
                    rust_missing_forbid_hits.append(rel)
                if unsafe_matches:
                    rust_unsafe_hits.append(f"{rel}:{unsafe_matches}")
            per_file.append(
                {
                    "path": rel,
                    "lang": "rust",
                    "stratum": stratum,
                    "loc": loc,
                    "forbid_unsafe_code": has_forbid,
                    "scoped_ffi_shim": is_scoped_ffi,
                }
            )

        elif suf == ".py":
            loc, bad = scan_python_source(raw)
            safe_host_loc += loc
            for hit in bad:
                py_forbidden_hits.append(f"{rel}:{hit}")
            per_file.append({"path": rel, "lang": "python", "stratum": "safe_host_python", "loc": loc})

    disjoint_proof_lean_loc = verified_lean_loc - tier2_model_loc
    project_owned_loc = tier1_spec_loc + tier2_model_loc + disjoint_proof_lean_loc + safe_host_loc
    full_repo_loc = project_owned_loc + vendored_canon_loc

    tier1_ratio_pct = round((100.0 * tier1_spec_loc / project_owned_loc), 4) if project_owned_loc else 100.0
    full_repo_ratio_pct = round((100.0 * tier1_spec_loc / full_repo_loc), 4) if full_repo_loc else 100.0

    # Transitive Tier-1 closure = Tier-1 SecuritySpec + strictly imported Tier-2 Spec modules
    loc_by_path: dict[str, int] = {str(entry["path"]): int(str(entry["loc"])) for entry in per_file}
    tier1_imported_rels: list[str] = []
    tier1_path = repo / TIER1_REL
    if tier1_path.exists():
        for imp in re.findall(r"(?m)^\s*import\s+(QuicheCodeCert\.Spec\.[A-Za-z0-9_]+)\s*$", tier1_path.read_text(encoding="utf-8")):
            imp_rel = "lean/" + imp.replace(".", "/") + ".lean"
            if imp_rel in loc_by_path and imp_rel != TIER1_REL:
                tier1_imported_rels.append(imp_rel)
    tier1_transitive_loc = tier1_spec_loc + sum(loc_by_path[r] for r in tier1_imported_rels)
    tier1_transitive_pct = (
        round((100.0 * tier1_transitive_loc / project_owned_loc), 4) if project_owned_loc else 100.0
    )

    passed = (
        tier1_spec_loc > 0
        and tier1_ratio_pct <= 5.0
        and not lean_forbidden_hits
        and not rust_unsafe_hits
        and not rust_missing_forbid_hits
        and not py_forbidden_hits
        and (tier1_spec_loc + tier2_model_loc + disjoint_proof_lean_loc + safe_host_loc == project_owned_loc)
    )

    return {
        "schema_version": "quiche-trust-boundary-v1",
        "repo_root": ".",
        "files_scanned": len(per_file),
        "anti_goodhart_vendor_excluded": True,
        "tier1_spec_loc": tier1_spec_loc,
        "tier2_model_loc": tier2_model_loc,
        "verified_lean_loc": verified_lean_loc,
        "disjoint_proof_lean_loc": disjoint_proof_lean_loc,
        "safe_host_loc": safe_host_loc,
        "scoped_ffi_shim_loc": scoped_ffi_shim_loc,
        "project_owned_loc": project_owned_loc,
        "vendored_canon_loc": vendored_canon_loc,
        "full_repo_loc": full_repo_loc,
        "tier1_ratio_pct": tier1_ratio_pct,
        "full_repo_ratio_pct": full_repo_ratio_pct,
        "tier1_transitive_loc": tier1_transitive_loc,
        "tier1_transitive_pct": tier1_transitive_pct,
        "tier1_budget_pct": 5.0,
        "scoped_ffi_shims": sorted(SCOPED_FFI_SHIM_RELS),
        "lean_forbidden_hits": lean_forbidden_hits,
        "rust_unsafe_hits": rust_unsafe_hits,
        "rust_missing_forbid_hits": rust_missing_forbid_hits,
        "py_forbidden_hits": py_forbidden_hits,
        "passed": passed,
        "per_file": per_file,
    }


def run_self_tests() -> dict[str, Any]:
    """12 hard-negative scanner & classifier self-tests (zero tautological inline checks)."""
    checks: list[dict[str, object]] = []

    def rec(name: str, ok: bool, detail: str = "") -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})

    # 1. anti_goodhart_vendor_excluded: 500-LOC vendor CANNOT rescue a Tier-1 > 5% breach
    with tempfile.TemporaryDirectory() as td:
        r = Path(td)
        (r / "lean/QuicheCodeCert/Spec").mkdir(parents=True)
        (r / "lean/QuicheCodeCert/Proofs").mkdir(parents=True)
        (r / "lean/Vendor").mkdir(parents=True)
        (r / TIER1_REL).write_text("\n".join(f"def s{i} : Prop := True" for i in range(20)) + "\n", encoding="utf-8")
        (r / "lean/QuicheCodeCert/Proofs/P.lean").write_text("\n".join(f"theorem t{i} : True := trivial" for i in range(80)) + "\n", encoding="utf-8")
        (r / VENDOR_REL).write_text("\n".join(f"def v{i} : Nat := {i}" for i in range(500)) + "\n", encoding="utf-8")
        res = audit_repository(r)
        rec(
            "anti_goodhart_vendor_excluded",
            (not res["passed"]) and res["tier1_ratio_pct"] == 20.0 and res["full_repo_ratio_pct"] < 5.0,
            f"owned={res['tier1_ratio_pct']}% full={res['full_repo_ratio_pct']}%",
        )

    # 2. reject_zero_tier1_loc
    with tempfile.TemporaryDirectory() as td:
        r = Path(td)
        (r / "lean/QuicheCodeCert/Proofs").mkdir(parents=True)
        (r / "lean/QuicheCodeCert/Proofs/P.lean").write_text("theorem t : True := trivial\n", encoding="utf-8")
        res = audit_repository(r)
        rec("reject_zero_tier1_loc", (not res["passed"]) and res["tier1_spec_loc"] == 0)

    # 3. reject_silent_pass_mirage_rc0 (even when stdout echoes WITNESS_*)
    v1, ok1 = classify_reintro_result(0, "WITNESS_H1_RETIRE_CID_INFINITE_LOOP test result: ok.", "WITNESS_H1_RETIRE_CID_INFINITE_LOOP")
    rec("reject_silent_pass_mirage_rc0", v1 == "FAIL_SILENT_PASS_MIRAGE" and not ok1, v1)

    # 4. reject_compile_error_spoofing_witness
    v2, ok2 = classify_reintro_result(101, "error[E0425]: WITNESS_H1_RETIRE_CID_INFINITE_LOOP could not compile", "WITNESS_H1_RETIRE_CID_INFINITE_LOOP")
    rec("reject_compile_error_spoofing_witness", v2 == "FAIL_COMPILE_ERROR_NOT_WITNESS" and not ok2, v2)

    # 5. accept_real_witness_failure
    v3, ok3 = classify_reintro_result(101, "panicked at WITNESS_H2_PATH_EVENT_QUEUE_UNBOUNDED\ntest result: FAILED.", "WITNESS_H2_PATH_EVENT_QUEUE_UNBOUNDED")
    rec("accept_real_witness_failure", v3 == "PASS_BUG_CAUGHT" and ok3, v3)

    # 6. reject_rust_string_spoofed_forbid_unsafe
    s6 = strip_rust_comments_and_mask_literals('let _ = "#![forbid(unsafe_code)]";\nfn f() {}\n', mask_strings=True)
    rec("reject_rust_string_spoofed_forbid_unsafe", not bool(RUST_FORBID_UNSAFE_RE.search(s6)))

    # 7. reject_rust_unsafe_after_quote_char_literal
    s7 = strip_rust_comments_and_mask_literals("fn f() { let q = '\"'; unsafe { } }\n", mask_strings=True)
    rec("reject_rust_unsafe_after_quote_char_literal", bool(RUST_UNSAFE_RE.search(s7)))

    # 8. reject_unsafe_after_slash_star_string_literal
    s8 = strip_rust_comments_and_mask_literals('fn f() { let _ = "/*"; unsafe { } }\n', mask_strings=True)
    rec("reject_unsafe_after_slash_star_string_literal", bool(RUST_UNSAFE_RE.search(s8)))

    # 9. reject_lean_sorry_after_dash_string_literal (same line!)
    s9 = strip_lean_comments_and_strings('def bad : String := "https://example.com -- not a comment" ++ sorry\n', mask_strings=True)
    rec("reject_lean_sorry_after_dash_string_literal", bool(LEAN_FORBIDDEN_RE.search(s9)))

    # 10. reject_lean_sorry_after_quote_char_literal & primed ident safety
    s10a = strip_lean_comments_and_strings("def c := '\"'; def bad := sorry\n", mask_strings=True)
    s10b = strip_lean_comments_and_strings("theorem foo (s s' : Nat) : s = s := rfl\ntheorem evil : False := sorry\n", mask_strings=True)
    rec(
        "reject_lean_char_quote_and_primed_ident",
        bool(LEAN_FORBIDDEN_RE.search(s10a)) and bool(LEAN_FORBIDDEN_RE.search(s10b)),
    )

    # 11. reject_python_eval_after_string_literal
    _, py_bad = scan_python_source('x = "eval(1)"\ny = eval("2")\n')
    rec("reject_python_eval_after_string_literal", len(py_bad) == 1 and "eval()" in py_bad[0], str(py_bad))

    # 12. reject_lean_axiom_in_tier1_security_spec (zero file exemptions)
    with tempfile.TemporaryDirectory() as td:
        r = Path(td)
        (r / "lean/QuicheCodeCert/Spec").mkdir(parents=True)
        (r / "lean/QuicheCodeCert/Proofs").mkdir(parents=True)
        (r / TIER1_REL).write_text("axiom backdoor : False\n", encoding="utf-8")
        (r / "lean/QuicheCodeCert/Proofs/P.lean").write_text("\n".join(f"theorem t{i} : True := trivial" for i in range(40)) + "\n", encoding="utf-8")
        res = audit_repository(r)
        rec(
            "reject_lean_axiom_in_tier1_security_spec",
            (not res["passed"]) and any("SecuritySpec.lean" in h and "axiom" in h for h in res["lean_forbidden_hits"]),
            str(res["lean_forbidden_hits"]),
        )

    passed = all(c["ok"] for c in checks)
    return {
        "schema_version": "quiche-trust-audit-selftest-v1",
        "total": len(checks),
        "passed_count": sum(1 for c in checks if c["ok"]),
        "passed": passed,
        "checks": checks,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="QuicheCodeCert Dual-TCB trust auditor")
    sub = parser.add_subparsers(dest="cmd")

    p_b = sub.add_parser("boundary", help="Run Dual-TCB boundary audit")
    p_b.add_argument("--repo", default=".")
    p_b.add_argument("--self-test", action="store_true")
    p_b.add_argument("--write", default="")
    p_b.add_argument("--pretty", action="store_true")

    p_st = sub.add_parser("self-test", help="Run hard-negative scanner self-tests")
    p_st.add_argument("--pretty", action="store_true")

    args = parser.parse_args()
    if args.cmd == "self-test":
        out = run_self_tests()
        print(json.dumps(out, indent=2 if args.pretty else None))
        return 0 if out["passed"] else 1

    repo = Path(getattr(args, "repo", ".")).resolve()
    rep = audit_repository(repo)
    if getattr(args, "self_test", False):
        st = run_self_tests()
        rep["self_test"] = st
        rep["passed"] = bool(rep["passed"] and st["passed"])
    txt = json.dumps(rep, indent=2 if getattr(args, "pretty", False) else None) + "\n"
    write = getattr(args, "write", "")
    if write:
        Path(write).write_text(txt, encoding="utf-8", newline="\n")
    else:
        sys.stdout.write(txt)
    return 0 if rep["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
