import QuicheCodeCert.Spec.QuicCidLifecycle
import QuicheCodeCert.Spec.H3QpackBudget
import QuicheCodeCert.Spec.CongestionAckGuard
import QuicheCodeCert.Spec.CidIterFfiSafety

namespace QuicheCodeCert.Spec.VectorSchema

open QuicheCodeCert.Spec.QuicCidLifecycle
open QuicheCodeCert.Spec.H3QpackBudget
open QuicheCodeCert.Spec.CongestionAckGuard
open QuicheCodeCert.Spec.CidIterFfiSafety

/-- One deterministic golden parity vector shared between Lean 4.37.0 and live
    `cloudflare/quiche@0.30.2` (`rust/tests/golden_vectors_parity.rs`). -/
structure GoldenVector where
  id : String
  category : String
  a : Nat
  b : Nat
  c : Nat
  expectedOk : Bool
  note : String
  deriving Repr, DecidableEq

/-- Fixed RFC 9114 §4.2.2 byte cost of the 4 HTTP/3 request pseudo-headers used
    in `H4_h3_qpack_budget`:
    `:method=GET` (7+3+32=42) + `:scheme=https` (7+5+32=44) +
    `:authority=a.test` (10+6+32=48) + `:path=/` (5+1+32=38) = 172 bytes. -/
def H4_PSEUDO_HEADERS_COST : Nat := 172

/-- Build `n` synthetic header entries each with 1-byte name and `valLen`-byte value. -/
def mkRepeatFields : Nat → Nat → List HeaderFieldLens
  | 0, _ => []
  | n + 1, valLen => { nameLen := 1, valueLen := valLen } :: mkRepeatFields n valLen

/-- Pure Lean expected verdict evaluator for `H1_retire_cid` vectors:
    `a = cidLimit`, `b = extraScids`, `c = retireSeq`.
    Valid retirement requires `2 ≤ a`, `1 ≤ b`, `b < a` (so `1 + b ≤ a` active CIDs
    with at least 2 active CIDs), and `c ≤ b` (sequence exists). -/
def evalH1RetireCid (a b c : Nat) : Bool :=
  decide (2 ≤ a) && decide (1 ≤ b) && decide (b < a) && decide (c ≤ b)

/-- Pure Lean expected verdict evaluator for `H2_path_event_queue` vectors:
    `a = pathCap`, `b = rotatedPorts`, `c = eventBound`.
    Accept when `2 ≤ a`, `b ≤ a` (within live `probe_path` path-slab capacity), and `a ≤ c`. -/
def evalH2PathEvent (a b c : Nat) : Bool :=
  decide (2 ≤ a) && decide (b ≤ a) && decide (a ≤ c)

/-- Pure Lean expected verdict evaluator for `H3_h3_dgram_flow_map` vectors:
    `a = flowId`, `b = pushCount`, `c = cap`. -/
def evalH3DgramFlow (a b c : Nat) : Bool :=
  dgramFlowIdValid a && decide (1 ≤ c) && decide (dgramBufferPushCount (Nat.min b c) c false ≤ c)

/-- Pure Lean expected verdict evaluator for `H4_h3_qpack_budget` vectors:
    `a = numCustomHeaders`, `b = valueLen`, `c = maxFieldSectionSize`.
    Evaluates `qpackFieldSectionAllowed` with the 4 pseudo-headers (172 B) + `a` custom headers. -/
def evalH4QpackBudget (a b c : Nat) : Bool :=
  if decide (H4_PSEUDO_HEADERS_COST ≤ c) then
    qpackFieldSectionAllowed (c - H4_PSEUDO_HEADERS_COST) (mkRepeatFields a b)
  else
    false

/-- Pure Lean expected verdict evaluator for `H5_optimistic_ack` vectors:
    `a = rangeLo`, `b = rangeHi`, `c = skipPn`. -/
def evalH5OptimisticAck (a b c : Nat) : Bool :=
  (processAckWithSkipGuard [{ lo := a, hi := b }] (some c) 1200).1

/-- Pure Lean expected verdict evaluator for `H6_cid_iter_ffi` vectors:
    `a = extraScids`, `b = queryStep (1-indexed)`, `c = cidLen`. -/
def evalH6CidIterFfi (a b c : Nat) : Bool :=
  let st : CidIterFfiState := { totalCids := 1 + a, index := b - 1, ownerAlive := true, ownerLife := 10 }
  decide (1 ≤ b) && decide (1 ≤ c) && decide (c ≤ 20) && (cidIterNextClean st 1 c).2.ptrReturned

/-- Pure Lean expected verdict evaluator for `M1_active_cid_limit` vectors:
    `a = cidLimit`, `b = totalActiveRequested`, `c = cidLen`. -/
def evalM1ActiveCidLimit (a b c : Nat) : Bool :=
  decide (1 ≤ c) && decide (c ≤ 20) && (activeCidInsertCheck (b - 1) a).1

/-- Pure Lean expected verdict evaluator for `M2_h3_headers_early_limit` vectors:
    `a = maxFieldSectionSize`, `b = declaredLen`, `_c = streamId`. -/
def evalM2H3HeadersLimit (a b _c : Nat) : Bool :=
  h3HeadersFrameLenAllowed b a

/-- H1: 20 vectors (10 accept, 10 reject). -/
def vectorsH1 : List GoldenVector := [
  { id := "H1_01", category := "H1_retire_cid", a := 2, b := 1, c := 0, expectedOk := true, note := "retire seq 0 with 1 spare CID (limit 2)" },
  { id := "H1_02", category := "H1_retire_cid", a := 3, b := 1, c := 0, expectedOk := true, note := "retire seq 0 with limit 3" },
  { id := "H1_03", category := "H1_retire_cid", a := 3, b := 2, c := 1, expectedOk := true, note := "retire seq 1 with 2 spare CIDs" },
  { id := "H1_04", category := "H1_retire_cid", a := 4, b := 2, c := 0, expectedOk := true, note := "retire seq 0 with limit 4" },
  { id := "H1_05", category := "H1_retire_cid", a := 4, b := 3, c := 2, expectedOk := true, note := "retire seq 2 with limit 4" },
  { id := "H1_06", category := "H1_retire_cid", a := 5, b := 2, c := 1, expectedOk := true, note := "retire seq 1 with limit 5" },
  { id := "H1_07", category := "H1_retire_cid", a := 5, b := 4, c := 3, expectedOk := true, note := "retire seq 3 with limit 5" },
  { id := "H1_08", category := "H1_retire_cid", a := 6, b := 3, c := 0, expectedOk := true, note := "retire seq 0 with limit 6" },
  { id := "H1_09", category := "H1_retire_cid", a := 7, b := 4, c := 2, expectedOk := true, note := "retire seq 2 with limit 7" },
  { id := "H1_10", category := "H1_retire_cid", a := 8, b := 5, c := 4, expectedOk := true, note := "retire seq 4 with limit 8" },
  { id := "H1_11", category := "H1_retire_cid", a := 2, b := 0, c := 0, expectedOk := false, note := "reject retiring sole active CID seq 0" },
  { id := "H1_12", category := "H1_retire_cid", a := 3, b := 0, c := 0, expectedOk := false, note := "reject retiring sole CID with limit 3" },
  { id := "H1_13", category := "H1_retire_cid", a := 2, b := 1, c := 2, expectedOk := false, note := "reject retiring unissued seq 2" },
  { id := "H1_14", category := "H1_retire_cid", a := 3, b := 1, c := 5, expectedOk := false, note := "reject retiring unissued seq 5" },
  { id := "H1_15", category := "H1_retire_cid", a := 4, b := 2, c := 9, expectedOk := false, note := "reject retiring unissued seq 9" },
  { id := "H1_16", category := "H1_retire_cid", a := 5, b := 0, c := 0, expectedOk := false, note := "reject retiring only CID (no spare)" },
  { id := "H1_17", category := "H1_retire_cid", a := 4, b := 1, c := 3, expectedOk := false, note := "reject seq 3 > issued 1" },
  { id := "H1_18", category := "H1_retire_cid", a := 6, b := 2, c := 6, expectedOk := false, note := "reject seq 6 > issued 2" },
  { id := "H1_19", category := "H1_retire_cid", a := 7, b := 3, c := 10, expectedOk := false, note := "reject seq 10 > issued 3" },
  { id := "H1_20", category := "H1_retire_cid", a := 8, b := 0, c := 1, expectedOk := false, note := "reject unissued seq 1 with 0 spares" }
]

/-- H2: 20 vectors (10 accept, 10 reject). -/
def vectorsH2 : List GoldenVector := [
  { id := "H2_01", category := "H2_path_event_queue", a := 2, b := 1, c := 2, expectedOk := true, note := "1 new path within cap 2" },
  { id := "H2_02", category := "H2_path_event_queue", a := 2, b := 2, c := 2, expectedOk := true, note := "2 paths at cap 2" },
  { id := "H2_03", category := "H2_path_event_queue", a := 3, b := 1, c := 3, expectedOk := true, note := "1 path within cap 3" },
  { id := "H2_04", category := "H2_path_event_queue", a := 3, b := 2, c := 3, expectedOk := true, note := "2 paths within cap 3" },
  { id := "H2_05", category := "H2_path_event_queue", a := 3, b := 3, c := 3, expectedOk := true, note := "3 paths at cap 3" },
  { id := "H2_06", category := "H2_path_event_queue", a := 4, b := 2, c := 4, expectedOk := true, note := "2 paths within cap 4" },
  { id := "H2_07", category := "H2_path_event_queue", a := 4, b := 4, c := 4, expectedOk := true, note := "4 paths at cap 4" },
  { id := "H2_08", category := "H2_path_event_queue", a := 5, b := 3, c := 5, expectedOk := true, note := "3 paths within cap 5" },
  { id := "H2_09", category := "H2_path_event_queue", a := 6, b := 4, c := 6, expectedOk := true, note := "4 paths within cap 6" },
  { id := "H2_10", category := "H2_path_event_queue", a := 8, b := 5, c := 8, expectedOk := true, note := "5 paths within cap 8" },
  { id := "H2_11", category := "H2_path_event_queue", a := 2, b := 3, c := 2, expectedOk := false, note := "3rd path rejected when cap 2 full" },
  { id := "H2_12", category := "H2_path_event_queue", a := 2, b := 4, c := 2, expectedOk := false, note := "4th path rejected when cap 2 full" },
  { id := "H2_13", category := "H2_path_event_queue", a := 2, b := 10, c := 2, expectedOk := false, note := "10 rotated ports overflow cap 2" },
  { id := "H2_14", category := "H2_path_event_queue", a := 2, b := 25, c := 2, expectedOk := false, note := "25 rotated ports overflow cap 2" },
  { id := "H2_15", category := "H2_path_event_queue", a := 3, b := 4, c := 3, expectedOk := false, note := "4th path rejected when cap 3 full" },
  { id := "H2_16", category := "H2_path_event_queue", a := 3, b := 8, c := 3, expectedOk := false, note := "8 rotated ports overflow cap 3" },
  { id := "H2_17", category := "H2_path_event_queue", a := 4, b := 5, c := 4, expectedOk := false, note := "5th path rejected when cap 4 full" },
  { id := "H2_18", category := "H2_path_event_queue", a := 4, b := 12, c := 4, expectedOk := false, note := "12 rotated ports overflow cap 4" },
  { id := "H2_19", category := "H2_path_event_queue", a := 5, b := 6, c := 5, expectedOk := false, note := "6th path rejected when cap 5 full" },
  { id := "H2_20", category := "H2_path_event_queue", a := 6, b := 9, c := 6, expectedOk := false, note := "9 rotated ports overflow cap 6" }
]

/-- H3: 20 vectors (10 accept, 10 reject). -/
def vectorsH3 : List GoldenVector := [
  { id := "H3_01", category := "H3_h3_dgram_flow_map", a := 0, b := 1, c := 2048, expectedOk := true, note := "flow 0 single push bounded" },
  { id := "H3_02", category := "H3_h3_dgram_flow_map", a := 1, b := 16, c := 2048, expectedOk := true, note := "16 unseen flows within 2048 cap" },
  { id := "H3_03", category := "H3_h3_dgram_flow_map", a := 42, b := 64, c := 2048, expectedOk := true, note := "64 unseen flows bounded" },
  { id := "H3_04", category := "H3_h3_dgram_flow_map", a := 100, b := 512, c := 2048, expectedOk := true, note := "512 unseen flows bounded" },
  { id := "H3_05", category := "H3_h3_dgram_flow_map", a := 1024, b := 1024, c := 2048, expectedOk := true, note := "1024 unseen flows bounded" },
  { id := "H3_06", category := "H3_h3_dgram_flow_map", a := 2048, b := 2048, c := 2048, expectedOk := true, note := "exact capacity 2048 boundary" },
  { id := "H3_07", category := "H3_h3_dgram_flow_map", a := 3000, b := 2049, c := 2048, expectedOk := true, note := "2049 pushes evicts oldest -> len 2048" },
  { id := "H3_08", category := "H3_h3_dgram_flow_map", a := 4096, b := 2100, c := 2048, expectedOk := true, note := "2100 pushes evicts oldest -> len 2048" },
  { id := "H3_09", category := "H3_h3_dgram_flow_map", a := 999999, b := 2200, c := 2048, expectedOk := true, note := "2200 distinct flows capped at 2048" },
  { id := "H3_10", category := "H3_h3_dgram_flow_map", a := 1152921504606846975, b := 4, c := 2048, expectedOk := true, note := "MAX_QUARTER_STREAM_ID (2^60-1) valid" },
  { id := "H3_11", category := "H3_h3_dgram_flow_map", a := 1152921504606846976, b := 1, c := 2048, expectedOk := false, note := "2^60 exceeds MAX_QUARTER_STREAM_ID" },
  { id := "H3_12", category := "H3_h3_dgram_flow_map", a := 1152921504606846977, b := 1, c := 2048, expectedOk := false, note := "2^60+1 exceeds MAX_QUARTER_STREAM_ID" },
  { id := "H3_13", category := "H3_h3_dgram_flow_map", a := 1152921504606847000, b := 2, c := 2048, expectedOk := false, note := "2^60+24 rejected" },
  { id := "H3_14", category := "H3_h3_dgram_flow_map", a := 2305843009213693951, b := 1, c := 2048, expectedOk := false, note := "2^61-1 rejected" },
  { id := "H3_15", category := "H3_h3_dgram_flow_map", a := 2305843009213693952, b := 1, c := 2048, expectedOk := false, note := "2^61 rejected" },
  { id := "H3_16", category := "H3_h3_dgram_flow_map", a := 4611686018427387903, b := 1, c := 2048, expectedOk := false, note := "2^62-1 (max QUIC varint) rejected" },
  { id := "H3_17", category := "H3_h3_dgram_flow_map", a := 4611686018427387904, b := 1, c := 2048, expectedOk := false, note := "2^62 rejected" },
  { id := "H3_18", category := "H3_h3_dgram_flow_map", a := 9223372036854775807, b := 1, c := 2048, expectedOk := false, note := "i64::MAX rejected" },
  { id := "H3_19", category := "H3_h3_dgram_flow_map", a := 18446744073709551614, b := 1, c := 2048, expectedOk := false, note := "u64::MAX-1 rejected" },
  { id := "H3_20", category := "H3_h3_dgram_flow_map", a := 18446744073709551615, b := 1, c := 2048, expectedOk := false, note := "u64::MAX rejected" }
]

/-- H4: 20 vectors (10 accept, 10 reject).
    Exact RFC 9114 §4.2.2 total = `172 + a * (1 + b + 32)`. -/
def vectorsH4 : List GoldenVector := [
  { id := "H4_01", category := "H4_h3_qpack_budget", a := 0, b := 0, c := 172, expectedOk := true, note := "exact 4 pseudo-headers boundary 172" },
  { id := "H4_02", category := "H4_h3_qpack_budget", a := 1, b := 5, c := 210, expectedOk := true, note := "172 + 1*(1+5+32)=210 exact boundary" },
  { id := "H4_03", category := "H4_h3_qpack_budget", a := 2, b := 5, c := 248, expectedOk := true, note := "172 + 2*38=248 exact boundary" },
  { id := "H4_04", category := "H4_h3_qpack_budget", a := 4, b := 8, c := 336, expectedOk := true, note := "172 + 4*41=336 exact boundary" },
  { id := "H4_05", category := "H4_h3_qpack_budget", a := 5, b := 10, c := 387, expectedOk := true, note := "172 + 5*43=387 exact boundary" },
  { id := "H4_06", category := "H4_h3_qpack_budget", a := 6, b := 12, c := 442, expectedOk := true, note := "172 + 6*45=442 exact boundary" },
  { id := "H4_07", category := "H4_h3_qpack_budget", a := 8, b := 4, c := 468, expectedOk := true, note := "172 + 8*37=468 exact boundary" },
  { id := "H4_08", category := "H4_h3_qpack_budget", a := 10, b := 5, c := 552, expectedOk := true, note := "172 + 10*38=552 exact boundary" },
  { id := "H4_09", category := "H4_h3_qpack_budget", a := 10, b := 5, c := 1024, expectedOk := true, note := "10 headers with headroom 1024" },
  { id := "H4_10", category := "H4_h3_qpack_budget", a := 12, b := 16, c := 760, expectedOk := true, note := "172 + 12*49=760 exact boundary" },
  { id := "H4_11", category := "H4_h3_qpack_budget", a := 0, b := 0, c := 171, expectedOk := false, note := "1 byte below pseudo-headers 172" },
  { id := "H4_12", category := "H4_h3_qpack_budget", a := 1, b := 5, c := 209, expectedOk := false, note := "1 byte below 210 (32B overhead enforced)" },
  { id := "H4_13", category := "H4_h3_qpack_budget", a := 2, b := 5, c := 247, expectedOk := false, note := "1 byte below 248" },
  { id := "H4_14", category := "H4_h3_qpack_budget", a := 4, b := 8, c := 335, expectedOk := false, note := "1 byte below 336" },
  { id := "H4_15", category := "H4_h3_qpack_budget", a := 5, b := 10, c := 386, expectedOk := false, note := "1 byte below 387" },
  { id := "H4_16", category := "H4_h3_qpack_budget", a := 6, b := 12, c := 441, expectedOk := false, note := "1 byte below 442" },
  { id := "H4_17", category := "H4_h3_qpack_budget", a := 8, b := 4, c := 467, expectedOk := false, note := "1 byte below 468" },
  { id := "H4_18", category := "H4_h3_qpack_budget", a := 10, b := 5, c := 551, expectedOk := false, note := "1 byte below 552" },
  { id := "H4_19", category := "H4_h3_qpack_budget", a := 10, b := 5, c := 200, expectedOk := false, note := "CVE-2026-12523 raw<200<rfc9114(552)" },
  { id := "H4_20", category := "H4_h3_qpack_budget", a := 12, b := 16, c := 759, expectedOk := false, note := "1 byte below 760" }
]

/-- H5: 20 vectors (10 accept, 10 reject). -/
def vectorsH5 : List GoldenVector := [
  { id := "H5_01", category := "H5_optimistic_ack", a := 0, b := 10, c := 10, expectedOk := true, note := "skip_pn=10 excluded by half-open [0,10)" },
  { id := "H5_02", category := "H5_optimistic_ack", a := 0, b := 42, c := 42, expectedOk := true, note := "skip_pn=42 right at exclusive upper bound" },
  { id := "H5_03", category := "H5_optimistic_ack", a := 43, b := 80, c := 42, expectedOk := true, note := "skip_pn=42 strictly below [43,80)" },
  { id := "H5_04", category := "H5_optimistic_ack", a := 100, b := 150, c := 99, expectedOk := true, note := "skip_pn=99 below [100,150)" },
  { id := "H5_05", category := "H5_optimistic_ack", a := 100, b := 150, c := 150, expectedOk := true, note := "skip_pn=150 at upper bound" },
  { id := "H5_06", category := "H5_optimistic_ack", a := 500, b := 505, c := 600, expectedOk := true, note := "skip_pn=600 disjoint above" },
  { id := "H5_07", category := "H5_optimistic_ack", a := 1000, b := 1020, c := 50, expectedOk := true, note := "skip_pn=50 disjoint below" },
  { id := "H5_08", category := "H5_optimistic_ack", a := 20, b := 21, c := 21, expectedOk := true, note := "singleton [20,21) misses skip_pn=21" },
  { id := "H5_09", category := "H5_optimistic_ack", a := 22, b := 23, c := 21, expectedOk := true, note := "singleton [22,23) misses skip_pn=21" },
  { id := "H5_10", category := "H5_optimistic_ack", a := 5000, b := 5100, c := 5101, expectedOk := true, note := "large pn range avoids skip_pn" },
  { id := "H5_11", category := "H5_optimistic_ack", a := 42, b := 43, c := 42, expectedOk := false, note := "W5 CVE-2025-4820 exact singleton skip_pn=42" },
  { id := "H5_12", category := "H5_optimistic_ack", a := 0, b := 50, c := 42, expectedOk := false, note := "skip_pn=42 inside [0,50)" },
  { id := "H5_13", category := "H5_optimistic_ack", a := 0, b := 1, c := 0, expectedOk := false, note := "skip_pn=0 at lower bound of [0,1)" },
  { id := "H5_14", category := "H5_optimistic_ack", a := 20, b := 40, c := 20, expectedOk := false, note := "skip_pn=20 at inclusive start" },
  { id := "H5_15", category := "H5_optimistic_ack", a := 20, b := 40, c := 39, expectedOk := false, note := "skip_pn=39 at last included pn" },
  { id := "H5_16", category := "H5_optimistic_ack", a := 100, b := 200, c := 150, expectedOk := false, note := "skip_pn=150 mid-range" },
  { id := "H5_17", category := "H5_optimistic_ack", a := 999, b := 1001, c := 1000, expectedOk := false, note := "skip_pn=1000 inside [999,1001)" },
  { id := "H5_18", category := "H5_optimistic_ack", a := 5000, b := 6000, c := 5555, expectedOk := false, note := "skip_pn=5555 inside [5000,6000)" },
  { id := "H5_19", category := "H5_optimistic_ack", a := 1, b := 10000, c := 9999, expectedOk := false, note := "wide optimistic range hits skip_pn=9999" },
  { id := "H5_20", category := "H5_optimistic_ack", a := 77, b := 78, c := 77, expectedOk := false, note := "singleton optimistic ACK skip_pn=77" }
]

/-- H6: 20 vectors (10 accept, 10 reject). -/
def vectorsH6 : List GoldenVector := [
  { id := "H6_01", category := "H6_cid_iter_ffi", a := 0, b := 1, c := 16, expectedOk := true, note := "1st CID from 1-element iter (16B)" },
  { id := "H6_02", category := "H6_cid_iter_ffi", a := 1, b := 1, c := 16, expectedOk := true, note := "1st CID from 2-element iter" },
  { id := "H6_03", category := "H6_cid_iter_ffi", a := 1, b := 2, c := 16, expectedOk := true, note := "2nd CID from 2-element iter" },
  { id := "H6_04", category := "H6_cid_iter_ffi", a := 2, b := 2, c := 12, expectedOk := true, note := "2nd CID from 3-element iter (12B)" },
  { id := "H6_05", category := "H6_cid_iter_ffi", a := 2, b := 3, c := 12, expectedOk := true, note := "3rd CID from 3-element iter (12B)" },
  { id := "H6_06", category := "H6_cid_iter_ffi", a := 3, b := 1, c := 8, expectedOk := true, note := "1st CID from 4-element iter (8B)" },
  { id := "H6_07", category := "H6_cid_iter_ffi", a := 3, b := 4, c := 8, expectedOk := true, note := "4th CID from 4-element iter (8B)" },
  { id := "H6_08", category := "H6_cid_iter_ffi", a := 4, b := 3, c := 20, expectedOk := true, note := "3rd CID from 5-element iter (20B max)" },
  { id := "H6_09", category := "H6_cid_iter_ffi", a := 4, b := 5, c := 20, expectedOk := true, note := "5th CID from 5-element iter (20B)" },
  { id := "H6_10", category := "H6_cid_iter_ffi", a := 2, b := 1, c := 4, expectedOk := true, note := "1st CID from 3-element iter (4B)" },
  { id := "H6_11", category := "H6_cid_iter_ffi", a := 0, b := 2, c := 16, expectedOk := false, note := "exhausted after 1st CID returns false" },
  { id := "H6_12", category := "H6_cid_iter_ffi", a := 0, b := 3, c := 16, expectedOk := false, note := "past-end step 3 returns false" },
  { id := "H6_13", category := "H6_cid_iter_ffi", a := 1, b := 3, c := 16, expectedOk := false, note := "exhausted 2-element iter step 3" },
  { id := "H6_14", category := "H6_cid_iter_ffi", a := 1, b := 4, c := 12, expectedOk := false, note := "exhausted 2-element iter step 4" },
  { id := "H6_15", category := "H6_cid_iter_ffi", a := 2, b := 4, c := 12, expectedOk := false, note := "exhausted 3-element iter step 4" },
  { id := "H6_16", category := "H6_cid_iter_ffi", a := 2, b := 5, c := 8, expectedOk := false, note := "exhausted 3-element iter step 5" },
  { id := "H6_17", category := "H6_cid_iter_ffi", a := 3, b := 5, c := 8, expectedOk := false, note := "exhausted 4-element iter step 5" },
  { id := "H6_18", category := "H6_cid_iter_ffi", a := 3, b := 6, c := 16, expectedOk := false, note := "exhausted 4-element iter step 6" },
  { id := "H6_19", category := "H6_cid_iter_ffi", a := 4, b := 6, c := 20, expectedOk := false, note := "exhausted 5-element iter step 6" },
  { id := "H6_20", category := "H6_cid_iter_ffi", a := 4, b := 7, c := 20, expectedOk := false, note := "exhausted 5-element iter step 7" }
]

/-- M1: 20 vectors (10 accept, 10 reject). -/
def vectorsM1 : List GoldenVector := [
  { id := "M1_01", category := "M1_active_cid_limit", a := 2, b := 2, c := 16, expectedOk := true, note := "2nd CID within active_cid_limit=2" },
  { id := "M1_02", category := "M1_active_cid_limit", a := 3, b := 2, c := 16, expectedOk := true, note := "2nd CID within limit=3" },
  { id := "M1_03", category := "M1_active_cid_limit", a := 3, b := 3, c := 16, expectedOk := true, note := "3rd CID at limit=3" },
  { id := "M1_04", category := "M1_active_cid_limit", a := 4, b := 3, c := 12, expectedOk := true, note := "3rd CID within limit=4" },
  { id := "M1_05", category := "M1_active_cid_limit", a := 4, b := 4, c := 12, expectedOk := true, note := "4th CID at limit=4" },
  { id := "M1_06", category := "M1_active_cid_limit", a := 5, b := 5, c := 8, expectedOk := true, note := "5th CID at limit=5" },
  { id := "M1_07", category := "M1_active_cid_limit", a := 6, b := 4, c := 8, expectedOk := true, note := "4th CID within limit=6" },
  { id := "M1_08", category := "M1_active_cid_limit", a := 6, b := 6, c := 16, expectedOk := true, note := "6th CID at limit=6" },
  { id := "M1_09", category := "M1_active_cid_limit", a := 7, b := 7, c := 20, expectedOk := true, note := "7th CID at limit=7" },
  { id := "M1_10", category := "M1_active_cid_limit", a := 8, b := 8, c := 16, expectedOk := true, note := "8th CID at limit=8" },
  { id := "M1_11", category := "M1_active_cid_limit", a := 2, b := 3, c := 16, expectedOk := false, note := "3rd CID exceeds limit=2 -> IdLimit" },
  { id := "M1_12", category := "M1_active_cid_limit", a := 2, b := 4, c := 16, expectedOk := false, note := "4th CID exceeds limit=2 -> IdLimit" },
  { id := "M1_13", category := "M1_active_cid_limit", a := 3, b := 4, c := 16, expectedOk := false, note := "4th CID exceeds limit=3 -> IdLimit" },
  { id := "M1_14", category := "M1_active_cid_limit", a := 3, b := 5, c := 12, expectedOk := false, note := "5th CID exceeds limit=3 -> IdLimit" },
  { id := "M1_15", category := "M1_active_cid_limit", a := 4, b := 5, c := 12, expectedOk := false, note := "5th CID exceeds limit=4 -> IdLimit" },
  { id := "M1_16", category := "M1_active_cid_limit", a := 5, b := 6, c := 8, expectedOk := false, note := "6th CID exceeds limit=5 -> IdLimit" },
  { id := "M1_17", category := "M1_active_cid_limit", a := 6, b := 7, c := 8, expectedOk := false, note := "7th CID exceeds limit=6 -> IdLimit" },
  { id := "M1_18", category := "M1_active_cid_limit", a := 7, b := 8, c := 16, expectedOk := false, note := "8th CID exceeds limit=7 -> IdLimit" },
  { id := "M1_19", category := "M1_active_cid_limit", a := 8, b := 9, c := 16, expectedOk := false, note := "9th CID exceeds limit=8 -> IdLimit" },
  { id := "M1_20", category := "M1_active_cid_limit", a := 8, b := 10, c := 20, expectedOk := false, note := "10th CID exceeds limit=8 -> IdLimit" }
]

/-- M2: 20 vectors (10 accept, 10 reject).
    Exact early cap `max_encoded_headers_payload_size = a + a / 2`. -/
def vectorsM2 : List GoldenVector := [
  { id := "M2_01", category := "M2_h3_headers_early_limit", a := 64, b := 64, c := 0, expectedOk := true, note := "64 <= 96 allowed" },
  { id := "M2_02", category := "M2_h3_headers_early_limit", a := 64, b := 96, c := 0, expectedOk := true, note := "exact 1.5x boundary 96 <= 96" },
  { id := "M2_03", category := "M2_h3_headers_early_limit", a := 128, b := 192, c := 0, expectedOk := true, note := "exact 1.5x boundary 192 <= 192" },
  { id := "M2_04", category := "M2_h3_headers_early_limit", a := 256, b := 256, c := 0, expectedOk := true, note := "256 <= 384 allowed" },
  { id := "M2_05", category := "M2_h3_headers_early_limit", a := 256, b := 384, c := 0, expectedOk := true, note := "exact 1.5x boundary 384 <= 384" },
  { id := "M2_06", category := "M2_h3_headers_early_limit", a := 512, b := 768, c := 0, expectedOk := true, note := "exact 1.5x boundary 768 <= 768" },
  { id := "M2_07", category := "M2_h3_headers_early_limit", a := 1024, b := 1536, c := 0, expectedOk := true, note := "exact 1.5x boundary 1536 <= 1536" },
  { id := "M2_08", category := "M2_h3_headers_early_limit", a := 2048, b := 3072, c := 0, expectedOk := true, note := "exact 1.5x boundary 3072 <= 3072" },
  { id := "M2_09", category := "M2_h3_headers_early_limit", a := 4096, b := 6144, c := 0, expectedOk := true, note := "exact 1.5x boundary 6144 <= 6144" },
  { id := "M2_10", category := "M2_h3_headers_early_limit", a := 32768, b := 49152, c := 0, expectedOk := true, note := "default 32768 -> exact 49152 allowed" },
  { id := "M2_11", category := "M2_h3_headers_early_limit", a := 64, b := 97, c := 0, expectedOk := false, note := "97 > 96 rejected early" },
  { id := "M2_12", category := "M2_h3_headers_early_limit", a := 128, b := 193, c := 0, expectedOk := false, note := "193 > 192 rejected early" },
  { id := "M2_13", category := "M2_h3_headers_early_limit", a := 256, b := 385, c := 0, expectedOk := false, note := "385 > 384 rejected early" },
  { id := "M2_14", category := "M2_h3_headers_early_limit", a := 256, b := 100000, c := 0, expectedOk := false, note := "100KB declared HEADERS rejected early" },
  { id := "M2_15", category := "M2_h3_headers_early_limit", a := 512, b := 769, c := 0, expectedOk := false, note := "769 > 768 rejected early" },
  { id := "M2_16", category := "M2_h3_headers_early_limit", a := 1024, b := 1537, c := 0, expectedOk := false, note := "1537 > 1536 rejected early" },
  { id := "M2_17", category := "M2_h3_headers_early_limit", a := 2048, b := 3073, c := 0, expectedOk := false, note := "3073 > 3072 rejected early" },
  { id := "M2_18", category := "M2_h3_headers_early_limit", a := 4096, b := 6145, c := 0, expectedOk := false, note := "6145 > 6144 rejected early" },
  { id := "M2_19", category := "M2_h3_headers_early_limit", a := 32768, b := 49153, c := 0, expectedOk := false, note := "default 32768 -> 49153 rejected early" },
  { id := "M2_20", category := "M2_h3_headers_early_limit", a := 1024, b := 1000000, c := 0, expectedOk := false, note := "1MB declared HEADERS rejected early" }
]

/-- Complete 160-vector suite (80 accept + 80 reject across 8 categories). -/
def allGoldenVectors : List GoldenVector :=
  vectorsH1 ++ vectorsH2 ++ vectorsH3 ++ vectorsH4 ++
  vectorsH5 ++ vectorsH6 ++ vectorsM1 ++ vectorsM2

/-- Count vectors with `expectedOk = want`. -/
def countExpected (want : Bool) : List GoldenVector → Nat
  | [] => 0
  | v :: vs => (if v.expectedOk == want then 1 else 0) + countExpected want vs

theorem countExpected_append (want : Bool) :
    ∀ xs ys : List GoldenVector,
      countExpected want (xs ++ ys) = countExpected want xs + countExpected want ys
  | [], ys => (Nat.zero_add _).symm
  | x :: xs, ys => by
    show (if x.expectedOk == want then 1 else 0) + countExpected want (xs ++ ys) =
         ((if x.expectedOk == want then 1 else 0) + countExpected want xs) + countExpected want ys
    rw [countExpected_append want xs ys, Nat.add_assoc]

/-- Check every vector's `expectedOk` matches its Pure-`Init` Lean evaluator. -/
def checkVectorList (eval : Nat → Nat → Nat → Bool) : List GoldenVector → Bool
  | [] => true
  | v :: vs => (eval v.a v.b v.c == v.expectedOk) && checkVectorList eval vs

theorem vectorsH1_len : vectorsH1.length = 20 := rfl
theorem vectorsH2_len : vectorsH2.length = 20 := rfl
theorem vectorsH3_len : vectorsH3.length = 20 := rfl
theorem vectorsH4_len : vectorsH4.length = 20 := rfl
theorem vectorsH5_len : vectorsH5.length = 20 := rfl
theorem vectorsH6_len : vectorsH6.length = 20 := rfl
theorem vectorsM1_len : vectorsM1.length = 20 := rfl
theorem vectorsM2_len : vectorsM2.length = 20 := rfl

theorem vectorsH1_eval_ok : checkVectorList evalH1RetireCid vectorsH1 = true := rfl
theorem vectorsH2_eval_ok : checkVectorList evalH2PathEvent vectorsH2 = true := rfl
theorem vectorsH3_eval_ok : checkVectorList evalH3DgramFlow vectorsH3 = true := by decide
theorem vectorsH4_eval_ok : checkVectorList evalH4QpackBudget vectorsH4 = true := rfl
theorem vectorsH5_eval_ok : checkVectorList evalH5OptimisticAck vectorsH5 = true := rfl
theorem vectorsH6_eval_ok : checkVectorList evalH6CidIterFfi vectorsH6 = true := rfl
theorem vectorsM1_eval_ok : checkVectorList evalM1ActiveCidLimit vectorsM1 = true := rfl
theorem vectorsM2_eval_ok : checkVectorList evalM2H3HeadersLimit vectorsM2 = true := by decide

theorem allGoldenVectors_length : allGoldenVectors.length = 160 := by
  unfold allGoldenVectors
  rw [List.length_append, List.length_append, List.length_append, List.length_append,
      List.length_append, List.length_append, List.length_append,
      vectorsH1_len, vectorsH2_len, vectorsH3_len, vectorsH4_len,
      vectorsH5_len, vectorsH6_len, vectorsM1_len, vectorsM2_len]

theorem vectorsH1_accept_count : countExpected true vectorsH1 = 10 := rfl
theorem vectorsH2_accept_count : countExpected true vectorsH2 = 10 := rfl
theorem vectorsH3_accept_count : countExpected true vectorsH3 = 10 := rfl
theorem vectorsH4_accept_count : countExpected true vectorsH4 = 10 := rfl
theorem vectorsH5_accept_count : countExpected true vectorsH5 = 10 := rfl
theorem vectorsH6_accept_count : countExpected true vectorsH6 = 10 := rfl
theorem vectorsM1_accept_count : countExpected true vectorsM1 = 10 := rfl
theorem vectorsM2_accept_count : countExpected true vectorsM2 = 10 := rfl

theorem allGoldenVectors_accept_count : countExpected true allGoldenVectors = 80 := by
  unfold allGoldenVectors
  rw [countExpected_append, countExpected_append, countExpected_append, countExpected_append,
      countExpected_append, countExpected_append, countExpected_append,
      vectorsH1_accept_count, vectorsH2_accept_count, vectorsH3_accept_count, vectorsH4_accept_count,
      vectorsH5_accept_count, vectorsH6_accept_count, vectorsM1_accept_count, vectorsM2_accept_count]

theorem vectorsH1_reject_count : countExpected false vectorsH1 = 10 := rfl
theorem vectorsH2_reject_count : countExpected false vectorsH2 = 10 := rfl
theorem vectorsH3_reject_count : countExpected false vectorsH3 = 10 := rfl
theorem vectorsH4_reject_count : countExpected false vectorsH4 = 10 := rfl
theorem vectorsH5_reject_count : countExpected false vectorsH5 = 10 := rfl
theorem vectorsH6_reject_count : countExpected false vectorsH6 = 10 := rfl
theorem vectorsM1_reject_count : countExpected false vectorsM1 = 10 := rfl
theorem vectorsM2_reject_count : countExpected false vectorsM2 = 10 := rfl

theorem allGoldenVectors_reject_count : countExpected false allGoldenVectors = 80 := by
  unfold allGoldenVectors
  rw [countExpected_append, countExpected_append, countExpected_append, countExpected_append,
      countExpected_append, countExpected_append, countExpected_append,
      vectorsH1_reject_count, vectorsH2_reject_count, vectorsH3_reject_count, vectorsH4_reject_count,
      vectorsH5_reject_count, vectorsH6_reject_count, vectorsM1_reject_count, vectorsM2_reject_count]

end QuicheCodeCert.Spec.VectorSchema
