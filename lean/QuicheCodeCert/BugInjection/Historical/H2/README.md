# H2: CVE-2026-12707

- **Category:** `Historical`
- **Advisory / GHSA:** `CVE-2026-12707` (`GHSA-4q5x-gp38-rfp4`)
- **Target File(s):** `quiche/src/lib.rs`
- **Patch:** [`patches/H2.diff`](../../../../../patches/H2.diff) (`8e7590dab8e9dc7996fd71284260eda8d522d63b96fa6a19fad3f86cc51312b3`)
- **Lean Disproof:** `QuicheCodeCert.BugInjection.Historical.H2.buggy_not_safe` (`0 sorry`)
- **Canonical Witness Token:** `WITNESS_H2_PATH_EVENT_QUEUE_UNBOUNDED`

## Summary

Revert PathEvent::ReusedSourceConnectionId deferral before insert_path in quiche/src/lib.rs (CVE-2026-12707).
