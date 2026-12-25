# M1: QUICHE-MUT-M1

- **Category:** `Mutants`
- **Advisory / GHSA:** `QUICHE-MUT-M1`
- **Target File(s):** `quiche/src/cid.rs`
- **Patch:** [`patches/M1.diff`](../../../../../patches/M1.diff) (`87baa94e2f97e4d3b182bf335bd8657a1ee63c1bb063665e84aeb791cc7eb68c`)
- **Lean Disproof:** `QuicheCodeCert.BugInjection.Mutants.M1.buggy_not_safe` (`0 sorry`)
- **Canonical Witness Token:** `WITNESS_M1_ACTIVE_CID_LIMIT_BYPASS`

## Summary

Mutant M1: remove active_connection_id_limit capacity enforcement in BoundedNonEmptyConnectionIdVecDeque::insert (quiche/src/cid.rs).
