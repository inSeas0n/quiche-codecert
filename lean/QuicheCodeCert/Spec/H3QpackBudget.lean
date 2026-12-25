import Vendor.ConstellationCoreSingle

namespace QuicheCodeCert.Spec.H3QpackBudget

open ConstellationCore.Protocol
open ConstellationCore.CertComb

/-- RFC 9297 Section 2.1 maximum Quarter Stream ID (`tokio-quiche/src/http3/driver/mod.rs`).
    `MAX_QUARTER_STREAM_ID = (1 << 60) - 1 = 1152921504606846975`. -/
def MAX_QUARTER_STREAM_ID : Nat := 1152921504606846975

/-- Server-side pending HTTP/3 datagram buffer cap (`tokio-quiche/src/http3/driver/datagram.rs`). -/
def PENDING_DGRAM_CAPACITY : Nat := 2048

/-- Default `SETTINGS_MAX_FIELD_SECTION_SIZE` (`quiche/src/h3/mod.rs`). -/
def SETTINGS_MAX_FIELD_SECTION_SIZE_DEFAULT : Nat := 32768

/-- RFC 9114 Section 4.2.2 per-header-field byte overhead (`quiche/src/h3/qpack/decoder.rs`). -/
def QPACK_FIELD_OVERHEAD : Nat := 32

/-- Validated RFC 9297 `DgramFlowId::new` (`id <= MAX_QUARTER_STREAM_ID`). -/
def dgramFlowIdValid (flowId : Nat) : Bool :=
  decide (flowId ≤ MAX_QUARTER_STREAM_ID)

/-- Bounded HTTP/3 datagram flow-map / pending-buffer admission (`Q03` / `CVE-2026-12708`).
    When `seenFlow` is true or `flows >= fMax`, cardinality does not grow past `fMax`
    (evicting the oldest pending entry when full). -/
def dgramBufferPushCount (flows fMax : Nat) (seenFlow : Bool) : Nat :=
  if seenFlow then flows
  else if decide (flows < fMax) then flows + 1
  else flows

/-- Operational state for `PendingDgramBuffer` (`tokio-quiche/src/http3/driver/datagram.rs`). -/
structure PendingDgramState where
  buffered : Nat
  cap : Nat
  overflowObserved : Bool
  deriving Repr, DecidableEq

/-- Clean `PendingDgramBuffer::push` with eviction-at-capacity (`CVE-2026-12708`). -/
def pendingDgramPushClean (st : PendingDgramState) (flowId : Nat) : PendingDgramState :=
  if dgramFlowIdValid flowId then
    let evicted := if decide (st.cap ≤ st.buffered) then st.buffered - 1 else st.buffered
    let nextBuf := if decide (0 < st.cap) then evicted + 1 else 0
    { st with
      buffered := nextBuf
      overflowObserved := st.overflowObserved || decide (st.cap < nextBuf) }
  else
    { st with
      overflowObserved := st.overflowObserved || decide (st.cap < st.buffered) }

/-- Reverted H3 push (`CVE-2026-12708`): omits capacity eviction, allowing unbounded growth
    while preserving the identical violation observer expression. -/
def pendingDgramPushReverted (st : PendingDgramState) (flowId : Nat) : PendingDgramState :=
  if dgramFlowIdValid flowId then
    let nextBuf := st.buffered + 1
    { st with
      buffered := nextBuf
      overflowObserved := st.overflowObserved || decide (st.cap < nextBuf) }
  else
    { st with
      overflowObserved := st.overflowObserved || decide (st.cap < st.buffered) }

/-- Clean `TransSys` for bounded `PendingDgramBuffer`. -/
def pendingDgramCleanSys (cap : Nat) : TransSys PendingDgramState :=
  { init := fun s => s.buffered = 0 ∧ s.cap = cap ∧ s.overflowObserved = false
    step := fun s s' =>
      (∃ fid, s' = pendingDgramPushClean s fid) ∨
      (s.buffered > 0 ∧ s' = { s with buffered := s.buffered - 1 }) }

/-- Reverted `TransSys` for unbounded `PendingDgramBuffer` (`CVE-2026-12708`). -/
def pendingDgramRevertedSys (cap : Nat) : TransSys PendingDgramState :=
  { init := fun s => s.buffered = 0 ∧ s.cap = cap ∧ s.overflowObserved = false
    step := fun s s' => ∃ fid, s' = pendingDgramPushReverted s fid }

/-- A decoded HTTP/3 field entry modeled by `(nameLen, valueLen)` bytes. -/
structure HeaderFieldLens where
  nameLen : Nat
  valueLen : Nat
  deriving Repr, DecidableEq

/-- Exact RFC 9114 Section 4.2.2 byte cost of a decoded field list:
    each field contributes `nameLen + valueLen + 32`. -/
def rfc9114FieldListSize : List HeaderFieldLens → Nat
  | [] => 0
  | f :: fs => (f.nameLen + f.valueLen + QPACK_FIELD_OVERHEAD) + rfc9114FieldListSize fs

/-- Exact `FieldListSizeTracker` model (`quiche/src/h3/qpack/decoder.rs`, `CVE-2026-12523`).
    Subtracts `32` in `on_field_start` and `nameLen + valueLen` in `on_field_part_decoded`. -/
def qpackTrackFields : List HeaderFieldLens → Nat → Option Nat
  | [], rem => some rem
  | f :: fs, rem =>
    if decide (QPACK_FIELD_OVERHEAD ≤ rem) then
      let rem1 := rem - QPACK_FIELD_OVERHEAD
      let body := f.nameLen + f.valueLen
      if decide (body ≤ rem1) then
        qpackTrackFields fs (rem1 - body)
      else
        none
    else
      none

/-- Returns `true` iff `FieldListSizeTracker` accepts `fields` under `maxSize`. -/
def qpackFieldSectionAllowed (maxSize : Nat) (fields : List HeaderFieldLens) : Bool :=
  match qpackTrackFields fields maxSize with
  | some _ => true
  | none => false

/-- Aggregate HTTP/3 + QPACK memory budget check (`Q04` / `verify_quiche82_z3.py`). -/
def h3QpackMemoryAllowed (tblBytes blkStreams perStreamCost memCap : Nat) : Bool :=
  decide (1 ≤ perStreamCost) && decide (1 ≤ memCap) &&
  decide (tblBytes + blkStreams * perStreamCost ≤ memCap)

/-- Early HTTP/3 `HEADERS` frame length cap (`quiche/src/h3/stream.rs`, `M2`):
    `max_encoded_headers_payload_size = maxFieldSectionSize + maxFieldSectionSize / 2`. -/
def maxEncodedHeadersPayloadSize (maxFieldSectionSize : Nat) : Nat :=
  maxFieldSectionSize + maxFieldSectionSize / 2

/-- Early `Stream::set_frame_payload_len` guard for `HEADERS` frames (`M2`). -/
def h3HeadersFrameLenAllowed (declaredLen maxFieldSectionSize : Nat) : Bool :=
  decide (declaredLen ≤ maxEncodedHeadersPayloadSize maxFieldSectionSize)

/-- QPACK dynamic table eviction capacity check (`Q08`). -/
def qpackEvictInsertAllowed (tCur tEvict tIns tCap : Nat) : Bool :=
  decide (tEvict ≤ tCur) && decide (tIns ≤ tCap) && decide (tCur - tEvict + tIns ≤ tCap)

end QuicheCodeCert.Spec.H3QpackBudget
