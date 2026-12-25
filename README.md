<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg" />
    <img alt="QuicheCodeCert v1.0.0: Pure-Init Lean 4.37.0 and Rust+C-FFI Verification Suite for cloudflare/quiche 0.30.2" src="assets/hero-light.svg" width="900" />
  </picture>
</p>

# QuicheCodeCert (`v1.0.0`)

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25638771.svg)](https://doi.org/10.5281/zenodo.25638771)

**Pure-`Init` Lean `4.37.0` & Live Rust+C-FFI Real-Code Formal Verification Suite for [`cloudflare/quiche@0.30.2`](https://github.com/cloudflare/quiche/tree/0.30.2)**

> **Attribution & Non-Affiliation:** Authored by **Jordan D. Endres** (Independent Researcher, Madison, WI; ORCID [`0009-0007-1081-324X`](https://orcid.org/0009-0007-1081-324X); [jordanendres.com](https://jordanendres.com)) with AI assistance from Antigravity (`Gemini 4 Neon (XHigh)`). Independent personal research; not affiliated with, endorsed by, or sponsored by Cloudflare, Inc., the IETF, Google LLC, or Alphabet Inc.

<!-- fleet:constellation:start -->
Part of the **@inSeas0n Formal Verification Constellation** — building on [`ConstellationCore v1.5.0`](https://doi.org/10.5281/zenodo.25448872) alongside [`RustlsCodeCert`](https://doi.org/10.5281/zenodo.25451905), [`CurlCodeCert`](https://doi.org/10.5281/zenodo.25552916), and [`OpenSSLCodeCert`](https://doi.org/10.5281/zenodo.25552947).
<!-- fleet:constellation:end -->

---

## Verified Headline Metrics (`0 B` GPU)

| Dimension | Verified Result | Source Artifact |
| :--- | :--- | :--- |
| **Upstream Target (Read-Only Pin)** | `cloudflare/quiche` tag `0.30.2` (`39247d722b59b470723cc4dad51ed2bad9f63d46`, `BSD-2-Clause`, 17 LF-canonical SHA-256 files) | [`artifacts/upstream_pin.json`](artifacts/upstream_pin.json) |
| **Pure-`Init` Lean `4.37.0` Kernel** | **41** positive modules (40 owned + 1 vendored `ConstellationCoreSingle.lean` v1.5.0), **99/99** Lake jobs, **0** Mathlib, **0** `sorry`, **0** `native_decide` | [`lean/lakefile.toml`](lean/lakefile.toml) |
| **Audited Public Theorems** | **98** project-owned public theorems (**90** zero-axiom `[]`, **8** `[propext]`, **0** `Classical.choice`, **0** `Quot.sound`) + **254** vendored canon = **352** total | [`lean/VerifyAxioms.lean`](lean/VerifyAxioms.lean) |
| **Palomar 5-Kernel Replay** | **19** headline `example`s + **36** `#guard_msgs` axiom pins (`30 []`, `6 [propext]`) replayed across **5/5** kernels (`KERNEL_PARANOID`) | [`lean/Challenge.lean`](lean/Challenge.lean), [`comparator.json`](comparator.json) |
| **Live Rust+C-FFI Parity** | **160/160** deterministic Lean-emitted vectors (**80** accept / **80** reject, `agreement_rate = 1.0`, `pearson_r = 1.0`, `PASS_EXACT_PARITY`) | [`artifacts/rust_parity_receipt.json`](artifacts/rust_parity_receipt.json) |
| **`BugInjection/` & CVE-Reintro** | **8/8** machine-checked disproofs (`0 sorry`) & **8/8** isolated `TemporaryDirectory()` catches (`PASS_BUG_CAUGHT`, `live_repo_unchanged = true`) | [`artifacts/rc_cve_reintro_receipt.json`](artifacts/rc_cve_reintro_receipt.json) |
| **Negative Controls** | **8/8** lowercase `lean/neg/neg_01..08.lean` fail kernel checking (`rc = 1`) | [`lean/neg/`](lean/neg/) |
| **Anti-Goodhart Dual TCB** | **0.9524%** Tier-1 (`41 / 4,305` project-owned LOC, vendor excluded; **0.4873%** across `8,414` full-repo LOC; `rc` `beta_audit = 0.9148% <= 5.00%`) | [`artifacts/trust_boundary_report.json`](artifacts/trust_boundary_report.json) |
| **Live Upstream Security Status** | `CLEAR_PUBLIC_PATCHED_UPSTREAM` (`0` unpatched defects, `auto_embargo_latched = false`, `zero_day_embargo_triggered = false`) | [`artifacts/live_audit_report.json`](artifacts/live_audit_report.json) |

---

## Formalized Advisories & Security Mutants (`H1`–`H6`, `M1`–`M2`)

| Case | Advisory / GHSA | Patched In | Target Upstream File(s) | Security Property | Canonical Witness Token |
| :---: | :--- | :---: | :--- | :--- | :--- |
| **H1** | `CVE-2025-7054` (`GHSA-m3hh-f9gh-74c2`) | `0.24.5` | `quiche/src/lib.rs`, `quiche/src/cid.rs` | Snapshot `RETIRE_CONNECTION_ID` loop terminates (no infinite self-retire spin) | `WITNESS_H1_RETIRE_CID_INFINITE_LOOP` |
| **H2** | `CVE-2026-12707` (`GHSA-4q5x-gp38-rfp4`) | `0.29.3` | `quiche/src/lib.rs` | Deferred `PathEvent::ReusedSourceConnectionId` bounds queue by path capacity | `WITNESS_H2_PATH_EVENT_QUEUE_UNBOUNDED` |
| **H3** | `CVE-2026-12708` (`GHSA-wcm9-jv39-r963`) | `0.23.0` | `tokio-quiche/src/http3/driver/datagram.rs` | Bounded `PendingDgramBuffer` (`2048`) + RFC 9297 `DgramFlowId` range cap | `WITNESS_H3_H3_DGRAM_FLOW_MAP_UNBOUNDED` |
| **H4** | `CVE-2026-12523` (`GHSA-4fgf-9xrr-88gf`) | `0.29.3` | `quiche/src/h3/qpack/decoder.rs` | RFC 9114 §4.2.2 32-byte per-field overhead in `FieldListSizeTracker` | `WITNESS_H4_H3_QPACK_FIELD_BUDGET_BYPASS` |
| **H5** | `CVE-2025-4820` (`GHSA-2v9p-3p3h-w56j`) | `0.24.4` | `quiche/src/recovery/{congestion,gcongestion}/recovery.rs` | Skipped packet-number ACK rejected (`OptimisticAckDetected`, 0 CWND growth) | `WITNESS_H5_OPTIMISTIC_ACK_CWND_INFLATION` |
| **H6** | `CVE-2026-11941` (`GHSA-mh64-ph39-mrc9`) | `0.29.2` | `quiche/src/ffi.rs` | Borrowing C-FFI `ConnectionIdIter` prevents dangling-pointer UAF | `WITNESS_H6_CID_ITER_FFI_UAF` |
| **M1** | `QUICHE-MUT-M1` (RFC 9000 §5.1) | `0.30.2` | `quiche/src/cid.rs` | `active_connection_id_limit` enforces `IdLimit` on SCID/DCID insertion | `WITNESS_M1_ACTIVE_CID_LIMIT_BYPASS` |
| **M2** | `QUICHE-MUT-M2` (RFC 9114 §4.2.2) | `0.30.2` | `quiche/src/h3/stream.rs` | Early `HEADERS` frame length limit (`1.5x max_field_section_size`) before buffering | `WITNESS_M2_H3_HEADERS_EARLY_LIMIT_BYPASS` |

---

## Reproducing All Verification Gates

Run from the repository root (`quiche-codecert/`):

```bash
# 1. Pure-Init Lean 4.37.0 build, Challenge/VerifyAxioms, 8/8 neg/ failures, & 160-vector LF parity
(cd lean && lake build)
(cd lean && ./".lake/build/bin/emit_golden_vectors" --stdout | diff -u ../artifacts/golden_vectors.json -)

# 2. Clone read-only upstream pin & build static BoringSSL (-DOPENSSL_NO_ASM=ON, 0 NASM, 0 libclang)
git clone --depth 1 --branch 0.30.2 https://github.com/cloudflare/quiche.git third_party/quiche
python3 scripts/build_boringssl.py --repo .

# 3. Run 160/160 live Rust+C-FFI parity & 8/8 isolated TempDir CVE-reintroduction
python3 scripts/verify_all.py --strict
python3 scripts/run_cve_reintro.py --repo . --pretty

# 4. Run Anti-Goodhart Dual-TCB audit (12 self-tests), live upstream audit, ruff, & pytest
python3 scripts/trust_audit.py boundary --repo . --self-test --pretty
python3 scripts/audit_live_quiche.py --repo . --pretty
ruff check --no-cache scripts/ tests/
pytest tests/ -v -p no:cacheprovider
```

---

## Documentation & Licenses

- **Technical Report:** [`docs/REPORT.md`](docs/REPORT.md)
- **Trusted Computing Base & Scoped C-FFI Audit:** [`docs/TRUSTED_BASE.md`](docs/TRUSTED_BASE.md)
- **Defensive Disclosure Policy:** [`SECURITY.md`](SECURITY.md)
- **Licenses:** Code under [`LICENSE`](LICENSE) (MIT), structured data/receipts under [`LICENSE-DATA-CC0`](LICENSE-DATA-CC0) (CC0-1.0), documentation under [`LICENSE-DOCS-CC-BY-4.0`](LICENSE-DOCS-CC-BY-4.0) (CC-BY-4.0). Pinned upstream `cloudflare/quiche@0.30.2` is `BSD-2-Clause` and remains gitignored under `third_party/`.
