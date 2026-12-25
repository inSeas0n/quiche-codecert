# H3: CVE-2026-12708

- **Category:** `Historical`
- **Advisory / GHSA:** `CVE-2026-12708` (`GHSA-wcm9-jv39-r963`)
- **Target File(s):** `tokio-quiche/src/http3/driver/datagram.rs`
- **Patch:** [`patches/H3.diff`](../../../../../patches/H3.diff) (`7cf176251830dbad7a13ddab0ce8c41df034f01f67db67cb4fd4ffd4cfeae8cf`)
- **Lean Disproof:** `QuicheCodeCert.BugInjection.Historical.H3.buggy_not_safe` (`0 sorry`)
- **Canonical Witness Token:** `WITNESS_H3_H3_DGRAM_FLOW_MAP_UNBOUNDED`

## Summary

Revert PENDING_DGRAM_CAPACITY eviction bound in tokio-quiche/src/http3/driver/datagram.rs (CVE-2026-12708).
