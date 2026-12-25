# H1: CVE-2025-7054

- **Category:** `Historical`
- **Advisory / GHSA:** `CVE-2025-7054` (`GHSA-m3hh-f9gh-74c2`)
- **Target File(s):** `quiche/src/lib.rs`
- **Patch:** [`patches/H1.diff`](../../../../../patches/H1.diff) (`f27b0df212d4211a32d42ad145a6c3451fc4386f81d0a5e96e6778cde4e67329`)
- **Lean Disproof:** `QuicheCodeCert.BugInjection.Historical.H1.buggy_not_safe` (`0 sorry`)
- **Canonical Witness Token:** `WITNESS_H1_RETIRE_CID_INFINITE_LOOP`

## Summary

Revert RETIRE_CONNECTION_ID snapshot loop in quiche/src/lib.rs back to infinite while-let spin on self-retirement (CVE-2025-7054).
