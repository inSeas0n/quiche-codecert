# M2: QUICHE-MUT-M2

- **Category:** `Mutants`
- **Advisory / GHSA:** `QUICHE-MUT-M2`
- **Target File(s):** `quiche/src/h3/stream.rs`
- **Patch:** [`patches/M2.diff`](../../../../../patches/M2.diff) (`e574af2d7def11260aafa1b084541bbe450c653ff4f99f21d2d080e42118b508`)
- **Lean Disproof:** `QuicheCodeCert.BugInjection.Mutants.M2.buggy_not_safe` (`0 sorry`)
- **Canonical Witness Token:** `WITNESS_M2_H3_HEADERS_EARLY_LIMIT_BYPASS`

## Summary

Mutant M2: remove early HEADERS frame payload length limit in Stream::set_frame_payload_len (quiche/src/h3/stream.rs).
