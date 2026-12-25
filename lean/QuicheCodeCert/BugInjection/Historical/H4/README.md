# H4: CVE-2026-12523

- **Category:** `Historical`
- **Advisory / GHSA:** `CVE-2026-12523` (`GHSA-4fgf-9xrr-88gf`)
- **Target File(s):** `quiche/src/h3/qpack/decoder.rs`
- **Patch:** [`patches/H4.diff`](../../../../../patches/H4.diff) (`fc308864a87b2e0357666629bbeae641a3127eb6cb1373cc03016e0133cc40ce`)
- **Lean Disproof:** `QuicheCodeCert.BugInjection.Historical.H4.buggy_not_safe` (`0 sorry`)
- **Canonical Witness Token:** `WITNESS_H4_H3_QPACK_FIELD_BUDGET_BYPASS`

## Summary

Revert 32-byte RFC 9114 §4.2.2 per-field overhead accounting in FieldListSizeTracker::on_field_start (CVE-2026-12523).
