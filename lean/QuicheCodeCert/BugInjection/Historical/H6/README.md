# H6: CVE-2026-11941

- **Category:** `Historical`
- **Advisory / GHSA:** `CVE-2026-11941` (`GHSA-mh64-ph39-mrc9`)
- **Target File(s):** `quiche/src/ffi.rs`
- **Patch:** [`patches/H6.diff`](../../../../../patches/H6.diff) (`9d801797dbcd51520f4ba78a92c30aa49eaecc67064c7873d9699c058aba32b4`)
- **Lean Disproof:** `QuicheCodeCert.BugInjection.Historical.H6.buggy_not_safe` (`0 sorry`)
- **Canonical Witness Token:** `WITNESS_H6_CID_ITER_FFI_UAF`

## Summary

Revert borrowing in quiche_connection_id_iter_next back to cloning owned ConnectionId dropped at scope exit (CVE-2026-11941).
