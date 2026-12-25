# H5: CVE-2025-4820

- **Category:** `Historical`
- **Advisory / GHSA:** `CVE-2025-4820` (`GHSA-2v9p-3p3h-w56j`)
- **Target File(s):** `quiche/src/recovery/congestion/recovery.rs`, `quiche/src/recovery/gcongestion/recovery.rs`
- **Patch:** [`patches/H5.diff`](../../../../../patches/H5.diff) (`125f17a4d4781c1bbef76abfd916c98a3ee0e7223a160224f6cac6fe08c295ef`)
- **Lean Disproof:** `QuicheCodeCert.BugInjection.Historical.H5.buggy_not_safe` (`0 sorry`)
- **Canonical Witness Token:** `WITNESS_H5_OPTIMISTIC_ACK_CWND_INFLATION`

## Summary

Revert skip_pn OptimisticAckDetected check in both LegacyRecovery and GRecovery (CVE-2025-4820).
