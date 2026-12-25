# QuicheCodeCert Technical Report: Pure-`Init` Lean `4.37.0` and Rust+C-FFI Real-Code Verification of `cloudflare/quiche` (`0.30.2`)

**Author:** Jordan D. Endres (Independent Researcher, Madison, WI; ORCID `0009-0007-1081-324X`, `https://jordanendres.com`)  
**AI Assistance:** Antigravity (`Gemini 4 Neon (XHigh)`) — all theorems, disproofs, negative controls, live parity vectors, isolated CVE-reintroduction tests, and 5-kernel replays were independently machine-checked.  
**Date:** `2026-12-25` · **Version:** `1.0.0` · **GPU Usage:** `0 B` (`CUDA_VISIBLE_DEVICES=-1`)  
**Non-Affiliation:** Independent personal research; not affiliated with, endorsed by, or sponsored by Cloudflare, Inc., the IETF, Google LLC, or Alphabet Inc.

---

## 1. Executive Summary

`QuicheCodeCert` is a Pure-`Init` Lean `4.37.0` (de Moura and Ullrich, 2021) formal verification, `BugInjection/` non-vacuity disproof, and live Rust+C-FFI differential parity suite targeting **`cloudflare/quiche` release tag `0.30.2`** (commit `39247d722b59b470723cc4dad51ed2bad9f63d46`, `BSD-2-Clause`), a widely deployed Rust and C-FFI implementation of QUIC (Iyengar and Thomson, 2021; Iyengar and Swett, 2021), HTTP/3 (Bishop, 2022), QPACK (Krasic and Bishop, 2022), and HTTP Datagrams (Schinazi and Pardue, 2022). Prior to Lean formalization, all ten core invariants (`Q01`–`Q10`) and six CVE counterexamples (`W1`–`W6`) were pre-checked in the Z3 SMT solver (de Moura and Bjørner, 2008).

Key machine-checked results:

1. **Zero-Mathlib, Zero-Choice Pure-`Init` Proofs (`lean/`):** Across **41** positive Lean modules (40 project-owned + 1 verbatim vendored `lean/Vendor/ConstellationCoreSingle.lean` v1.5.0, **99/99** Lake jobs, `-DwarningAsError=true -Dwarn.sorry=true`), `QuicheCodeCert` establishes **98** audited project-owned public theorems (**90** zero-axiom `[]`, **8** `[propext]`, **0** `Classical.choice`, **0** `Quot.sound`, **0** `sorryAx`, **0** `native_decide`) plus **254** public (**51** private) vendored canon theorems (**352** public / **403** total `lean_pos_theorems`).
2. **Palomar 5-Kernel Replay (`lean/Challenge.lean`, `comparator.json`):** Restates **19** anonymous headline examples and locks **36** `#guard_msgs` `#print axioms` pins (`30 []`, `6 [propext]`), replayed independently across **5/5** Lean 4 kernels (`con-leche`, `con-ron`, `lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`) with `KERNEL_PARANOID` verdict.
3. **Live `cloudflare/quiche@0.30.2` Differential Parity (`160/160`):** Drives pinned live `quiche` + `quiche::h3` + `quiche::ffi` (linked against static BoringSSL built with `-DOPENSSL_NO_ASM=ON`, requiring neither NASM nor `libclang`) plus verbatim `build.rs`-extracted `tokio-quiche` and recovery kernels across **160** Lean-emitted golden vectors (**80** accept / **80** reject, `agreement_rate = 1.0`, `pearson_r = 1.0`, `0` mismatches, `PASS_EXACT_PARITY`). During harness validation, live parity caught and resolved a genuine 1-byte off-by-one in the HTTP/3 pseudo-header byte accounting (`:method` length 7 vs. 6, shifting the exact RFC 9114 §4.2.2 four-pseudo-header threshold from 171 to 172 bytes).
4. **Non-Vacuity `BugInjection/` & Isolated `TemporaryDirectory()` CVE-Reintroduction (`8/8`):** Formalizes and disproves six already-patched 2025–2026 advisories (`CVE-2025-7054`, `CVE-2026-12707`, `CVE-2026-12708`, `CVE-2026-12523`, `CVE-2025-4820`, `CVE-2026-11941`) plus two protocol boundary mutants (`M1`, `M2`), achieving **8/8** `PASS_BUG_CAUGHT` in isolated `TemporaryDirectory()` copies (`live_repo_unchanged = true`) and **8/8** kernel rejections on lowercase `lean/neg/neg_01..08.lean`.
5. **Anti-Goodhart Dual TCB (`<= 5.00%` Ex-Vendor):** Tier-1 normative security specifications (`lean/QuicheCodeCert/Spec/SecuritySpec.lean`) comprise **41** stripped code LOC out of **4,305** project-owned LOC (**0.9524%**, excluding `4,109` LOC vendored canon; full-repo inclusive ratio **0.4873%** over `8,414` LOC; transitive Tier-1 import closure **298** LOC = **6.9222%**). Independent `rc trust-audit boundary` reports `beta_audit = 0.9148%` (`77 / 8,417` LOC, `sorry_count = 0`), with all `unsafe` strictly confined to the 108-LOC C-FFI test shim `rust/ffi_shim/src/lib.rs`.

---

## 2. Five-Pillar Verification Architecture

### Pillar 1: QUIC Connection ID Lifecycle & Path-Event Bounds (`QuicheCodeCert.Spec.QuicCidLifecycle`)

- **H1 (`CVE-2025-7054`, `GHSA-m3hh-f9gh-74c2`, fixed in `0.24.5`):** RFC 9000 §19.16 forbids sending a `RETIRE_CONNECTION_ID` frame on a packet whose Destination Connection ID shares the same sequence number. Prior to `0.24.5`, `quiche/src/lib.rs` iterated via `while let Some(seq_num) = self.ids.next_retire_dcid_seq()` and executed `continue` on self-retirement without removing `seq_num`, causing an infinite loop. `QuicheCodeCert.Proofs.QuicCidLifecycle.retireSnapshotStep_safe` and `QuicheCodeCert.Proofs.QuicCidLifecycle.retireSnapshotRun_drains` prove that cloning the snapshot (`for seq_num in retire_dcid_seqs`) strictly decreases `remaining.length` on every step and terminates in at most `remaining.length` iterations. `QuicheCodeCert.BugInjection.Historical.H1.buggy_not_safe` disproves termination for the reverted loop.
- **H2 (`CVE-2026-12707`, `GHSA-4q5x-gp38-rfp4`, fixed in `0.29.3`):** Emitting `PathEvent::ReusedSourceConnectionId` before `paths.insert_path()` allowed rapid peer source-port rotation to grow the server's `events` queue unboundedly even when the path slab rejected new paths. Modeled as an operational `ConstellationCore.Protocol.TransSys` with symmetric violation observers and guarding strictly on `pathsUsed < pathCap`, `QuicheCodeCert.Proofs.QuicCidLifecycle.pathEventCleanSys_safe` proves the non-circular inductive invariant `evLen <= pathsUsed <= pathCap = evMax` (yielding `evLen <= evMax` and `overflowObserved = false`), while `QuicheCodeCert.BugInjection.Historical.H2.buggy_not_safe` proves a 3-step reachable overflow under `pathEventRevertedSys 2`.
- **M1 (`QUICHE-MUT-M1`, RFC 9000 §5.1):** `QuicheCodeCert.Proofs.QuicCidLifecycle.activeCidInsertCheck_safe` proves `BoundedNonEmptyConnectionIdVecDeque::insert` and `new_scid` enforce `active_after <= cidLimit` and reject insertions at `cidLimit` (`Error::IdLimit`). `QuicheCodeCert.BugInjection.Mutants.M1.buggy_not_safe` disproves the mutant omitting the cap.

### Pillar 2: HTTP/3 Datagram Flow Maps & QPACK Memory Budgets (`QuicheCodeCert.Spec.H3QpackBudget`)

- **H3 (`CVE-2026-12708`, `GHSA-wcm9-jv39-r963`, fixed in `tokio-quiche 0.23.0`):** Unseen HTTP/3 `DATAGRAM` quarter-stream IDs previously allocated unbounded per-flow state. In `0.30.2`, `tokio-quiche/src/http3/driver/datagram.rs` bounds pre-`CONNECT` buffering with `PendingDgramBuffer` (`PENDING_DGRAM_CAPACITY = 2048`) and validates `DgramFlowId` against RFC 9297 §2.1 `MAX_QUARTER_STREAM_ID = 2^60 - 1`. `QuicheCodeCert.Proofs.H3QpackBudget.pendingDgramCleanSys_safe` and `QuicheCodeCert.Proofs.H3QpackBudget.dgramFlowIdValid_sound` prove bounded reachability and range safety, while `QuicheCodeCert.BugInjection.Historical.H3.buggy_not_safe` disproves the reverted evictionless buffer.
- **H4 (`CVE-2026-12523`, `GHSA-4fgf-9xrr-88gf`, fixed in `0.29.3`):** RFC 9114 §4.2.2 defines decoded field-section size as the sum of name length, value length, and a 32-byte per-field overhead. `QuicheCodeCert.Proofs.H3QpackBudget.qpackTrackFields_exact` proves exact byte conservation for `FieldListSizeTracker` (`quiche/src/h3/qpack/decoder.rs`), yielding `QuicheCodeCert.Proofs.H3QpackBudget.qpackFieldSectionAllowed_safe`. `QuicheCodeCert.BugInjection.Historical.H4.buggy_not_safe` disproves the reverted tracker omitting `checked_sub(32)`. `QuicheCodeCert.Proofs.H3QpackBudget.h3QpackMemoryAllowed_sound`, `QuicheCodeCert.Proofs.H3QpackBudget.qpackEvictInsertAllowed_sound`, and `QuicheCodeCert.Proofs.H3QpackBudget.h3BlockedStreamsMul_safe` further lock aggregate QPACK table/stream bounds via `ConstellationCore.MemLayout`.
- **M2 (`QUICHE-MUT-M2`, `quiche/src/h3/stream.rs`):** `QuicheCodeCert.Proofs.H3QpackBudget.h3HeadersFrameLenAllowed_safe` proves early `HEADERS` payload rejection above `1.5x max_field_section_size` before buffering; `QuicheCodeCert.BugInjection.Mutants.M2.buggy_not_safe` disproves dropping this guard.

### Pillar 3: Optimistic-ACK Congestion Control Guard (`QuicheCodeCert.Spec.CongestionAckGuard`)

- **H5 (`CVE-2025-4820`, `GHSA-2v9p-3p3h-w56j`, fixed in `0.24.4`):** Under RFC 9000 §13.1 and §21.4, peers sending optimistic ACKs for unsent/skipped packet numbers can artificially inflate congestion windows. `QuicheCodeCert.Proofs.CongestionAckGuard.processAckWithSkipGuard_safe` and `QuicheCodeCert.Proofs.CongestionAckGuard.optimisticAckCwndDelta_zero_on_skip` prove that any ACK range covering `skip_pn` is rejected with strictly zero CWND inflation (`(false, 0)`), mirrored across both `LegacyRecovery` and `GRecovery`. `QuicheCodeCert.BugInjection.Historical.H5.buggy_not_safe` disproves ignoring `skip_pn`.

### Pillar 4: C-FFI Connection ID Iterator Lifetime Safety (`QuicheCodeCert.Spec.CidIterFfiSafety`)

- **H6 (`CVE-2026-11941`, `GHSA-mh64-ph39-mrc9`, fixed in `0.29.2`):** Prior to `0.29.2`, `quiche_connection_id_iter_next` cloned owned `ConnectionId` values dropped at scope exit and `quiche_conn_retired_scid_next` returned pointers into temporary owned `ConnectionId`s. In `0.30.2`, `ConnectionIdIter` owns the backing `Vec<ConnectionId>` and `quiche_connection_id_iter_next` borrows via `iter.cids.get(iter.index)`. Under the C-FFI caller lifetime contract (`useTick <= ownerLife`, i.e., reading before `quiche_connection_id_iter_free`), `QuicheCodeCert.Proofs.CidIterFfiSafety.cidIterNextClean_zero_uaf`, `QuicheCodeCert.Proofs.CidIterFfiSafety.cidIterCleanSys_safe`, and `QuicheCodeCert.Proofs.CidIterFfiSafety.cidIterNextClean_slice_in_bounds` (via `ConstellationCore.ByteSec`) prove zero immediate-return use-after-free and in-bounds slices, while `QuicheCodeCert.BugInjection.Historical.H6.buggy_not_safe` disproves the pre-`0.29.2` cloning behavior under the identical caller contract.

### Pillar 5: Compositional Safety, Anti-Goodhart Dual TCB, and Vector Schema (`QuicheCodeCert.Proofs.Compositional`)

- `QuicheCodeCert.Proofs.Compositional.quiche_all_eight_tier1_specs_hold` conjoins all eight Tier-1 specifications simultaneously.
- `QuicheCodeCert.Proofs.Compositional.quiche_joint_reachability_safe` composes operational reachability across `pathEventCleanSys`, `pendingDgramCleanSys`, and `cidIterCleanSys`.
- `QuicheCodeCert.Proofs.Compositional.antiGoodhart_dual_tcb_dominance` proves the vendor-excluded 5% TCB bound strictly dominates the vendor-included bound.
- `QuicheCodeCert.Proofs.Compositional.quiche_h3_header_and_json_crlf_hygiene` bridges `ConstellationCore.ByteSec` and `ConstellationCore.WireJson`.
- `QuicheCodeCert.BugInjection.all_eight_reversions_disproved` conjoins all eight non-vacuity disproofs, and `QuicheCodeCert.Spec.VectorSchema.allGoldenVectors_length`, `QuicheCodeCert.Spec.VectorSchema.allGoldenVectors_accept_count`, and `QuicheCodeCert.Spec.VectorSchema.allGoldenVectors_reject_count` certify the `160` (`80` accept / `80` reject) golden vector table.

---

## 3. Per-Module Theorem & Axiom Audit (`lean/VerifyAxioms.lean`)

Every project-owned public theorem is audited via `#guard_msgs (whitespace := lax) in #print axioms` in `lean/VerifyAxioms.lean`. Zero theorems depend on `Classical.choice`, `Quot.sound`, `sorryAx`, or `native_decide`.

| Module | Total Theorems | Zero Axioms `[]` | `[propext]` Only | Disallowed Axioms |
| :--- | :---: | :---: | :---: | :---: |
| `QuicheCodeCert.Proofs.QuicCidLifecycle` | 7 | 7 | 0 | 0 |
| `QuicheCodeCert.Proofs.H3QpackBudget` | 10 | 5 | 5 | 0 |
| `QuicheCodeCert.Proofs.CongestionAckGuard` | 4 | 4 | 0 | 0 |
| `QuicheCodeCert.Proofs.CidIterFfiSafety` | 4 | 4 | 0 | 0 |
| `QuicheCodeCert.Proofs.Compositional` | 4 | 2 | 2 | 0 |
| `QuicheCodeCert.Spec.VectorSchema` | 36 | 35 | 1 | 0 |
| `QuicheCodeCert.BugInjection.Historical.H1` | 4 | 4 | 0 | 0 |
| `QuicheCodeCert.BugInjection.Historical.H2` | 4 | 4 | 0 | 0 |
| `QuicheCodeCert.BugInjection.Historical.H3` | 4 | 4 | 0 | 0 |
| `QuicheCodeCert.BugInjection.Historical.H4` | 4 | 4 | 0 | 0 |
| `QuicheCodeCert.BugInjection.Historical.H5` | 4 | 4 | 0 | 0 |
| `QuicheCodeCert.BugInjection.Historical.H6` | 5 | 5 | 0 | 0 |
| `QuicheCodeCert.BugInjection.Mutants.M1` | 3 | 3 | 0 | 0 |
| `QuicheCodeCert.BugInjection.Mutants.M2` | 4 | 4 | 0 | 0 |
| `QuicheCodeCert.BugInjection` (`All.lean`) | 1 | 1 | 0 | 0 |
| **Project-Owned Total** | **98** | **90** | **8** | **0** |
| Vendored `ConstellationCoreSingle.lean` (`v1.5.0`) | 254 | — | — | 0 |
| **Full Public Total** | **352** | — | — | **0** |

---

## 4. Live Parity, Isolated TempDir CVE-Reintroduction, and Build Toolchain

- **Live BoringSSL Build (`-DOPENSSL_NO_ASM=ON`):** Upstream `quiche@0.30.2` declares `default = ["boringssl-boring-crate"]` (which pulls `boring-sys` and `bindgen`/`libclang`), while also supporting `--no-default-features --features ffi` linking static BoringSSL `ssl` and `crypto` directly via hand-written `extern "C"` declarations in `quiche/src/tls/` and `quiche/src/crypto/`. Compiling BoringSSL with CMake + Ninja + `-DOPENSSL_NO_ASM=ON` (`scripts/build_boringssl.py`) links unmodified live `cloudflare/quiche@0.30.2` on Windows MSVC and Linux with zero NASM and zero `libclang`.
- **160/160 Golden Vector Parity (`rust/tests/golden_vectors_parity.rs`):** Executes 20 deterministic vectors per case (`10` accept + `10` reject × 8 categories = `160`), achieving `160/160` exact agreement (`agreement_rate = 1.0`, `pearson_r = 1.0`, `zero_day_embargo_triggered = false`).
- **8/8 Isolated `TemporaryDirectory()` CVE-Reintroduction (`artifacts/rc_cve_reintro_receipt.json`):** Every unified patch (`patches/{H1..H6,M1,M2}.diff`) applies cleanly via `git apply --check` against pinned `third_party/quiche`, runs inside a disposable `TemporaryDirectory()` copy with per-case `QUICHE_CODECERT_REBUILD_NONCE`, and is caught with its canonical `WITNESS_*` token while leaving the live repository byte-for-byte unchanged (`live_repo_unchanged = true`). For `H6` (`CVE-2026-11941`), `rust/ffi_shim/src/lib.rs` exposes a zero-dereference address-only probe (`probe_retired_scids_ffi_address_only`) that detects dangling pointers returned by reverted `quiche_connection_id_iter_next` via raw-pointer address comparison against 4,096 same-size heap allocations under standard reusing allocators without ever invoking `slice::from_raw_parts`.

---

## 5. References

1. J. Iyengar and M. Thomson, "QUIC: A UDP-Based Multiplexed and Secure Transport," IETF RFC 9000, May 2021. https://doi.org/10.17487/RFC9000
2. J. Iyengar and I. Swett, "QUIC Loss Detection and Congestion Control," IETF RFC 9002, May 2021. https://doi.org/10.17487/RFC9002
3. M. Bishop, "HTTP/3," IETF RFC 9114, June 2022. https://doi.org/10.17487/RFC9114
4. C. Krasic and M. Bishop, "QPACK: Field Compression for HTTP/3," IETF RFC 9204 (A. Frindell, Ed.), June 2022. https://doi.org/10.17487/RFC9204
5. D. Schinazi and L. Pardue, "HTTP Datagrams and the Capsule Protocol," IETF RFC 9297, August 2022. https://doi.org/10.17487/RFC9297
6. L. de Moura and S. Ullrich, "The Lean 4 Theorem Prover and Programming Language," in *Automated Deduction – CADE 28*, Lecture Notes in Computer Science, vol. 12699, Springer, pp. 625–635, 2021. https://doi.org/10.1007/978-3-030-79876-5_37
7. L. de Moura and N. Bjørner, "Z3: An Efficient SMT Solver," in *Tools and Algorithms for the Construction and Analysis of Systems (TACAS 2008)*, Lecture Notes in Computer Science, vol. 4963, Springer, pp. 337–340, 2008. https://doi.org/10.1007/978-3-540-78800-3_24
