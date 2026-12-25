# Trusted Computing Base & Modeling Boundary Audit (`quiche-codecert`)

This document provides exact, machine-audited Anti-Goodhart Dual-TCB accounting, scanner reconciliation, C-FFI scoping disclosure, and modeling boundaries for `QuicheCodeCert` (`v1.0.0`, targeting `cloudflare/quiche@0.30.2`, commit `39247d722b59b470723cc4dad51ed2bad9f63d46`).

---

## 1. Anti-Goodhart Dual-TCB Accounting (`artifacts/trust_boundary_report.json`)

To prevent vendored proof libraries from artificially diluting the Tier-1 specification ratio, `scripts/trust_audit.py` enforces the `<= 5.00%` Tier-1 budget strictly over the **4-strata project-owned denominator** (excluding `lean/Vendor/ConstellationCoreSingle.lean`, verified by the `anti_goodhart_vendor_excluded` negative self-test) and separately reports the **5-strata full-repository sum**.

### 4-Strata Project-Owned Breakdown (Vendor Excluded, `53` owned files)

| Stratum | Scope | Stripped Code LOC | Share of Owned LOC |
| :--- | :--- | ---: | ---: |
| **Stratum 1 — Tier-1 Normative Spec** | `lean/QuicheCodeCert/Spec/SecuritySpec.lean` | **41** | **0.9524%** (`<= 5.00%`) |
| **Stratum 2 — Tier-2 Executable Models** | `QuicCidLifecycle.lean` (64), `H3QpackBudget.lean` (79), `CongestionAckGuard.lean` (26), `CidIterFfiSafety.lean` (88), `VectorSchema.lean` (286) | **543** | **12.6132%** |
| **Stratum 3 — Disjoint Lean Proofs & BugInjection** | `Proofs/*`, `BugInjection/*`, `Challenge.lean`, `VerifyAxioms.lean`, `EmitGoldenVectors.lean`, `QuicheCodeCert.lean` | **1,102** | **25.5981%** |
| **Stratum 4 — Host Harness & Verification Scripts** | `rust/` (1,020 safe `#![forbid(unsafe_code)]` + 108 scoped C-FFI shim) + `scripts/` & `tests/` (1,491 Python) | **2,619** | **60.8362%** |
| **Project-Owned Total (4-Strata)** | **53 project-owned source files** | **4,305** | **100.0000%** |

### 5-Strata Full-Repository Breakdown (Vendor Included, `54` total files)

| Stratum | Scope | Stripped Code LOC | Share of Full Repo |
| :--- | :--- | ---: | ---: |
| **Project-Owned (Strata 1–4)** | All project `.lean`, `.rs`, and `.py` files | 4,305 | 51.1647% |
| **Stratum 5 — Vendored Canon (Excluded from Gate)** | `lean/Vendor/ConstellationCoreSingle.lean` (`v1.5.0`, SHA-256 `81612c0a66d0f6a78d5bf24e82d7f6deb6fae7819a8c57b4f40f1d01357256fc`) | 4,109 | 48.8353% |
| **Full-Repository Total (5-Strata)** | **54 scanned files** | **8,414** | **100.0000%** |

- **Normative Tier-1 Ratio (Vendor Excluded):** `41 / 4,305 = 0.9524% <= 5.00%` (strictly dominates inclusive `41 / 8,414 = 0.4873%`, proved generally in `QuicheCodeCert.Proofs.Compositional.antiGoodhart_dual_tcb_dominance`).
- **Transitive Tier-1 Import Closure (`SecuritySpec.lean` + 4 imported Tier-2 model modules):** `41 + 257 = 298` LOC (`6.9222%` of project-owned LOC: `SecuritySpec.lean` 41, `QuicCidLifecycle.lean` 64, `H3QpackBudget.lean` 79, `CongestionAckGuard.lean` 26, `CidIterFfiSafety.lean` 88; computed dynamically from `SecuritySpec.lean` imports in `scripts/trust_audit.py` and strictly excluding the unimported 286-LOC `VectorSchema.lean` parity table).

---

## 2. Exact Reconciliation: `scripts/trust_audit.py` vs. `rc trust-audit boundary`

| Metric | `scripts/trust_audit.py` | `rc trust-audit boundary` | Reconciliation Notes |
| :--- | ---: | ---: | :--- |
| **Files Scanned** | 54 | 54 | Exact match (`41` Lean + `5` Rust + `8` Python; `third_party/` and `neg/` excluded; zero file exemptions in `LEAN_FORBIDDEN_RE`) |
| **Total Full-Repo LOC** | 8,414 | 8,417 | +3 LOC delta from Python multi-line docstring line counting in `rc` vs. stdlib `tokenize` |
| **Lean `sorry` / Hole Count** | 0 | 0 | Exact match (`0 sorry`, `0 admit`, `0 native_decide`, `0 axiom`) |
| **Primary Boundary Metric** | `0.9524%` (Tier-1 Spec ex-vendor) | `0.9148%` (`beta_audit = 77 / 8,417`) | Both strictly `<= 5.00%`; `rc` boundary items (`77` LOC) are exclusively `rust/ffi_shim/src/lib.rs` |
| **Verdict** | `passed: true` (`12/12` self-tests) | `PASS_BOUNDARY_WITHIN_BUDGET` | Both fail-closed gates green |

---

## 3. Scoped C-FFI Test Shim & Harness Coverage Boundaries

1. **Zero-`unsafe` Safe Rust Core (`#![forbid(unsafe_code)]`):** Four of the five Rust source files (`rust/build.rs`, `rust/src/lib.rs`, `rust/tests/golden_vectors_parity.rs`, `rust/tests/bug_injection_witnesses.rs`, totaling `1,020` stripped LOC) enforce `#![forbid(unsafe_code)]` and contain `0 unsafe` blocks.
2. **Explicitly Scoped C-FFI Test Shim (`rust/ffi_shim/src/lib.rs`, `108` LOC):** Testing `CVE-2026-11941` (`H6`) requires invoking `cloudflare/quiche`'s exported `#[no_mangle] extern "C"` ABI functions (`quiche_conn_source_ids`, `quiche_conn_retired_scid_iter`, `quiche_connection_id_iter_next`, `quiche_connection_id_iter_free`). This FFI glue is isolated into a dedicated 108-LOC crate `rust/ffi_shim/src/lib.rs` explicitly excluded from `#![forbid(unsafe_code)]` and audited as `rc trust-audit boundary`'s sole `boundary_loc` (`77` span lines, `0.9148%` of repo, `1.7886%` excluding vendor). For `witness_h6` CVE-reintroduction, `probe_retired_scids_ffi_address_only` compares raw pointer addresses against 4,096 fresh same-size `Vec<u8>` allocations without ever calling `slice::from_raw_parts` (zero UB dereference under any allocator; detection relies on standard reusing allocators such as MSVC Heap, glibc, or jemalloc recycling the freed slot within 4,096 allocations). On clean `0.30.2` parity (`golden_vectors_parity.rs`), `probe_source_ids_ffi` reads the live borrowed slice soundly while `iter` remains alive.
3. **Direct-Crate vs. Verbatim `build.rs`-Extracted Coverage:**
   - **Direct Live `quiche` Crate (`H1`, `H2`, `H4`, `H6`, `M1`, `M2`):** Executed directly against compiled `third_party/quiche/quiche` (`--no-default-features --features ffi` linked to BoringSSL `OPENSSL_NO_ASM`). `H1` invokes `quiche`'s live `connection_id_retire_exotic_sequence` test in a disposable 2-member (`octets`, `quiche`) offline staging copy with a 3-second infinite-loop watchdog; `H2`, `H4`, `H6`, `M1`, and `M2` drive public `quiche::Connection`, `quiche::h3::Connection`, and `quiche::ffi` APIs directly.
   - **Verbatim `build.rs`-Extracted Upstream Kernels (`H3`, `H5`):** Because `tokio-quiche` unconditionally depends on `boring-sys`/`bindgen`/`libclang`, `rust/build.rs` extracts `DgramFlowId`, `MAX_QUARTER_STREAM_ID`, `PENDING_DGRAM_CAPACITY`, and `PendingDgramBuffer` verbatim from `third_party/quiche/tokio-quiche/src/http3/driver/{mod,datagram}.rs` using unique immutable line anchors outside all `patches/H3.diff` hunks, forced to re-run per TempDir via `QUICHE_CODECERT_REBUILD_NONCE`. Similarly, `H5` extracts and tests the verbatim `skip_pn` guard from **both** `quiche/src/recovery/congestion/recovery.rs` and `quiche/src/recovery/gcongestion/recovery.rs` (ensuring reverting either hunk fails closed) and optionally invokes upstream `prevent_optimistic_ack` when `QUICHE_CODECERT_FULL_UPSTREAM=1`.

---

## 4. Modeling Boundaries & Explicit Assumptions

- **Verified Kernel Assumption:** Formal proofs rely on Lean `4.37.0` Pure-`Init` typechecking (independently replayed across 5 kernels: `con-leche`, `con-ron`, `lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`) with permitted axiom subset `<= {propext}` (zero `Classical.choice`, zero `Quot.sound`, zero `sorryAx`).
- **Model-to-Implementation Bridge:** Lean models formalize the exact state-transition, budget-accounting, ACK-range, and FFI lifetime invariants of `cloudflare/quiche@0.30.2`. Correspondence to the compiled Rust/BoringSSL binary is empirically validated—not formally extracted—via `160/160` differential golden parity vectors (`r = 1.0`), `8/8` isolated TempDir CVE-reintroduction kills, and `9/9` comment-stripped source surface anchors (`scripts/audit_live_quiche.py`).
- **C-FFI Caller Contract Scope (`H6`):** `CidIterFfiLifetimeSpec` models immediate-return pointer validity under the standard C-FFI caller lifetime contract (`useTick <= ownerLife`, i.e., pointers obtained from `quiche_connection_id_iter_next` are read prior to `quiche_connection_id_iter_free`); temporal aliasing of previously returned pointers retained past `quiche_connection_id_iter_free` by a misbehaving C caller is outside the C-API contract.
- **Cryptographic Primitives & BoringSSL:** TLS 1.3 record encryption, AEAD, and X.509 validation inside BoringSSL C/C++ are out of scope for formal proof; `QuicheCodeCert` models and verifies QUIC transport, HTTP/3/QPACK framing/budgeting, recovery ACK validation, and C-FFI CID iterator lifetime safety.
- **Zero-Day / Live Defect Policy:** No unpatched vulnerability was found in `cloudflare/quiche@0.30.2` (`status: CLEAR_PUBLIC_PATCHED_UPSTREAM`, `auto_embargo_latched: false`). Any future failure automatically latches `SECURITY.md` coordinated disclosure.
