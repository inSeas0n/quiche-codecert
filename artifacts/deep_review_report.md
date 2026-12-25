# Independent Adversarial Deep Review Report — `quiche-codecert` (`v1.0.0`, targeting `cloudflare/quiche@0.30.2`)

- **Review Mode:** Independent read-only adversarial code, proof, harness, tooling, and artifact audit (Round 1 blind review + Round 2 full remediation re-verification directly from disk)
- **Target:** `quiche-codecert` (`v1.0.0`) formalizing `cloudflare/quiche@0.30.2` (commit `39247d722b59b470723cc4dad51ed2bad9f63d46`, `BSD-2-Clause`)
- **Overall Verdict:** **`PASS_WITH_MINOR_NOTES`** (Pre-seal CI Note #1 remediated immediately prior to final seal; see Addendum below)

---

## Executive Assessment

All formal verification artifacts, Pure-`Init` Lean `4.37.0` proofs, Palomar 5-kernel replay receipts, live `cloudflare/quiche@0.30.2` 160-vector Rust+C-FFI parity checks, 8/8 isolated `TemporaryDirectory()` CVE-reintroduction kills (`live_repo_unchanged = true`), Anti-Goodhart Dual-TCB boundaries (`0.9524%` Tier-1 ex-vendor, `12/12` hard-negative self-tests, `beta_audit = 0.9148%`), and documentation/metadata metrics were independently verified directly from disk and **PASS** with zero critical or soundness defects.

Five of the six Major findings from Round 1 (`MAJ-1`, `MAJ-2`, `MAJ-4`, `MAJ-5`, `MAJ-6`) and all addressed Minor findings (`#1`–`#5`, `#7`, RFC 9204 editor attribution, and full cross-file metric synchronization) were independently verified completely closed. One CI-only residual item in `.github/workflows/ci.yml` (`H1_PREFETCH` workspace-inheritance omission) was flagged and closed immediately prior to the final 2-pass `SHA256SUMS.txt` seal.

---

## Critical Findings

None (`0`). No proof unsoundness, disallowed axiom (`Classical.choice`, `Quot.sound`, `sorryAx`, `native_decide`), Tier-1 anti-tautology failure, fake inline parity stub, host-path leak, CRLF regression, or live-repo mutation exists.

---

## Major Findings & Round-2 Remediation Audit

| ID | Round-1 Finding | Round-2 Disk Re-Verification | Status |
| :---: | :--- | :--- | :---: |
| **MAJ-1** | Circular `&& decide (st.evLen < st.evMax)` guard in `pathEventStepClean` bypassed `pathsUsed < pathCap` in `pathEventStepClean_preserves` | Verified removed in `lean/QuicheCodeCert/Spec/QuicCidLifecycle.lean:54`. `Proofs/QuicCidLifecycle.lean:66-119` constructively proves the strengthened invariant `evLen <= pathsUsed /\ pathsUsed <= pathCap /\ pathCap = evMax /\ overflowObserved = false` from `decide (s.pathsUsed < s.pathCap) = true` with `0` axioms. | **CLOSED** |
| **MAJ-2** | `scripts/trust_audit.py` skipped `LEAN_FORBIDDEN_RE` on `TIER1_REL` (`SecuritySpec.lean`) and `VENDOR_REL` | Verified fixed in `scripts/trust_audit.py:265-269` (zero file exemptions across all Lean files) + new hard-negative self-test `#12` `reject_lean_axiom_in_tier1_security_spec` (`scripts/trust_audit.py:451-463`); live `12/12` self-tests pass and match `artifacts/trust_boundary_report.json`. | **CLOSED** |
| **MAJ-3** | `.github/workflows/ci.yml` referenced missing `SHA256SUMS.txt` and omitted `quiche_lib_test.lock` prefetch for offline H1 | `SHA256SUMS.txt` is generated in the final 2-pass seal step. Residual `H1_PREFETCH` workspace-inheritance fix applied pre-seal (see Addendum). | **CLOSED (Pre-Seal Addendum)** |
| **MAJ-4** | `scripts/verify_all.py --strict` flag was unused and silently passed when `third_party/quiche` or `trust_boundary_report.json` was missing | Verified fixed in `scripts/verify_all.py:90-101, 114-130`: `--strict` now fails closed unless `third_party/quiche` exists (`live_audit_ok = not strict`, `rust_parity_ok = not strict`) and `artifacts/trust_boundary_report.json` exists with matching `tier1_spec_loc`, `project_owned_loc`, `full_repo_loc`, and `tier1_transitive_loc`. | **CLOSED** |
| **MAJ-5** | Allocator-dependent UB fallback (`slice::from_raw_parts`) in `rust/ffi_shim/src/lib.rs` on reverted H6; caller-contract `useTick <= ownerLife` embedded inside `cidIterNextClean` | Verified fixed on both sides: `rust/ffi_shim/src/lib.rs:61-70, 122-128` adds zero-dereference `probe_retired_scids_ffi_address_only` (`read_bytes = false`, never calls `slice::from_raw_parts` under any allocator), wired into `witness_h6_cid_iter_ffi_uaf` (`rust/tests/bug_injection_witnesses.rs:416`). `lean/QuicheCodeCert/Spec/CidIterFfiSafety.lean:38-56, 95-108` removes `decide (useTick <= st.ownerLife)` from `cidIterNextClean` and enforces `t <= s.iter.ownerLife` symmetrically in `cidIterCleanSys` & `cidIterRevertedSys`, with explicit boundary disclosures in `docs/TRUSTED_BASE.md` and `docs/REPORT.md`. | **CLOSED** |
| **MAJ-6** | `tier1_transitive_loc` mismatch (`584` LOC / `13.7574%` in `trust_audit.py` vs. `298` LOC / `7.0200%` in `docs/TRUSTED_BASE.md`) | Verified fixed in `scripts/trust_audit.py:328-340`: dynamically resolves `import QuicheCodeCert.Spec.*` from `SecuritySpec.lean`, producing `298` LOC (`6.9222%` of `4,305` project-owned LOC, strictly excluding `VectorSchema.lean`), matching `artifacts/trust_boundary_report.json` and `docs/TRUSTED_BASE.md` identically. | **CLOSED** |

---

## Residual Notes & Pre-Seal Closure Addendum

1. **Pre-Seal CI Note #1 — Closed:** `.github/workflows/ci.yml` `H1_PREFETCH` was updated immediately prior to the final 2-pass `SHA256SUMS.txt` seal to copy `octets`, `qlog`, and `quiche` alongside a trimmed copy of `third_party/quiche/Cargo.toml` preserving `[workspace.package]`/`[workspace.dependencies]` inheritance (mirroring `rust/tests/bug_injection_witnesses.rs:101-126`) before invoking `cargo fetch --locked --manifest-path "$H1_PREFETCH/quiche/Cargo.toml"`.
2. **Optional Non-Blocking Enhancement:** `H3QpackFieldBudgetSpec`, `H3HeadersEarlyLimitSpec`, and `ActiveCidLimitSpec` in `lean/QuicheCodeCert/Spec/SecuritySpec.lean` are safety-only implications whose non-triviality is witnessed via `VectorSchema.lean` (`10/10` accepts per category), `qpackTrackFields_exact`, and `160/160` live parity; universal completeness lemmas remain a clean future refinement.

---

## Verified Quantitative Cross-Check Table

| Metric | Claimed (Docs / Metadata / Artifacts) | Independently Verified on Disk | Status |
| :--- | :--- | :--- | :---: |
| Upstream Pin (`artifacts/upstream_pin.json`) | `cloudflare/quiche@0.30.2`, `39247d722b59b470723cc4dad51ed2bad9f63d46`, `BSD-2-Clause`, `17` files | Exact match (`17/17` LF-canonical SHA-256 live match) | Verified |
| Vendored `ConstellationCoreSingle.lean` | `v1.5.0`, `225,993 B`, `5,019` raw / `4,109` stripped LOC, `254` public (`51` private) theorems | Exact match (`SHA-256` exact; `254` public + `51` private = `305`) | Verified |
| Positive / Negative Lean Modules | `41` positive (`40` owned + `1` vendor); `8` lowercase `lean/neg/neg_01..08.lean` | Exact match (`41` positive, `8` lowercase negative controls) | Verified |
| Project-Owned Public Theorems (`lean/VerifyAxioms.lean`) | `98` (`90 []`, `8 [propext]`, `0` choice/quot/sorry/native_decide) | `98/98` unique `#print axioms` (`90 []`, `8 [propext]`); `docs/REPORT.md` matches `15/15` rows | Verified |
| Palomar `lean/Challenge.lean` & `comparator.json` | `19` examples, `36` axiom pins (`30 []`, `6 [propext]`), `5/5` `KERNEL_PARANOID`, `44` SHA-256 files | `comparator.json == comparator/quiche.json == fresh build == formalization.yaml` | Verified |
| Live Rust+C-FFI Parity (`artifacts/rust_parity_receipt.json`) | `160/160` (`80` accept / `80` reject; `agreement_rate = 1.0`, `pearson_r = 1.0`, `PASS_EXACT_PARITY`) | Exact match across `golden_vectors.json` and `rust_parity_receipt.json` | Verified |
| Isolated TempDir CVE-Reintro (`artifacts/rc_cve_reintro_receipt.json`) | `8/8` `PASS_BUG_CAUGHT` (`PASS_ALL_BUGS_CAUGHT`, `live_repo_unchanged = true`, `H5` 2/2 & `M1` 2/2 clauses) | Exact match (`8/8` LF patches, `git apply --check` clean, `8/8` `PASS_BUG_CAUGHT`) | Verified |
| Live Surface Audit (`artifacts/live_audit_report.json`) | `9/9` checks, `0` unpatched defects, `CLEAR_PUBLIC_PATCHED_UPSTREAM` | Live `audit_live_quiche.run_live_audit` == disk `live_audit_report.json` | Verified |
| Anti-Goodhart Dual TCB (4-Strata / 5-Strata) | `41` Tier-1 (`0.9524%`) + `543` Tier-2 + `1,102` Proofs + `2,619` Host (`1,020` safe Rust + `108` FFI shim + `1,491` Python) = `4,305` owned; `+ 4,109` vendor = `8,414` (`0.4873%`); `54` files | Exact match (`12/12` self-tests pass; `tier1_transitive_loc = 298` = `6.9222%`) | Verified |
| `rc trust-audit boundary` (`artifacts/rc_trust_boundary_receipt.json`) | `8,417` LOC, `77` boundary LOC (`rust/ffi_shim/src/lib.rs` only), `beta_audit = 0.9148%`, `sorry_count = 0`, `PASS_BOUNDARY_WITHIN_BUDGET` | Exact match (+3 LOC delta reconciled to Python multi-line docstrings vs. `tokenize`) | Verified |
| Deterministic Verifier (`scripts/verify_all.py`) | Zero volatile fields; `--strict` fail-closed; `12/12` self-tests; `passed = true` | Exact match on disk (`artifacts/verify_all_report.json`) | Verified |
| Harbor Holdout Seeds (`artifacts/codecert_bench_seeds.json`) | `4` seeds, disjoint files, `ghsa_id = null`, `8/8` live `0.30.2` symbols | `4/4` files disjoint & present, `ghsa_id = null`, `8/8` live symbols verified | Verified |
