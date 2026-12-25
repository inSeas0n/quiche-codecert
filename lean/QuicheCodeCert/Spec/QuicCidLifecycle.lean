import Vendor.ConstellationCoreSingle

namespace QuicheCodeCert.Spec.QuicCidLifecycle

open ConstellationCore.Protocol

/-- Snapshot state for RETIRE_CONNECTION_ID frame emission (`quiche/src/lib.rs`).
    Models `retire_dcid_seqs` snapshot iteration (`for seq_num in retire_dcid_seqs`)
    skipping `seq_num == active_dcid_seq` per RFC 9000 Section 19.16. -/
structure RetireSnapshotState where
  remaining : List Nat
  activeDcidSeq : Nat
  emitted : Nat
  skippedSelf : Nat
  deriving Repr, DecidableEq

/-- One step of patched snapshot iteration: always consumes the head element
    from the cloned `retire_dcid_seqs` snapshot so `remaining.length` strictly
    decreases even when `seq == activeDcidSeq`. -/
def retireSnapshotStep (st : RetireSnapshotState) : RetireSnapshotState :=
  match st.remaining with
  | [] => st
  | seq :: rest =>
    if decide (seq = st.activeDcidSeq) then
      { st with remaining := rest, skippedSelf := st.skippedSelf + 1 }
    else
      { st with remaining := rest, emitted := st.emitted + 1 }

/-- Run snapshot iteration for `fuel` steps. -/
def retireSnapshotRun : Nat → RetireSnapshotState → RetireSnapshotState
  | 0, st => st
  | n + 1, st => retireSnapshotRun n (retireSnapshotStep st)

/-- Single-step retirement measure decrement (`Q01` / `CVE-2025-7054`). -/
def retireQueueDec (pend : Nat) : Nat :=
  pend - 1

/-- Operational transition system for path-event queuing (`CVE-2026-12707`).
    Clean quiche `0.30.2` (`quiche/src/lib.rs`) defers
    `PathEvent::ReusedSourceConnectionId` emission until `paths.insert_path`
    succeeds, bounding queue growth by `evMax`. -/
structure PathEventState where
  pathsUsed : Nat
  pathCap : Nat
  evLen : Nat
  evMax : Nat
  overflowObserved : Bool
  deriving Repr, DecidableEq

/-- One step of clean deferred path-event emission: pushes at most one event
    only when `pathsUsed < pathCap` (`insert_path` admits the new path — live
    `PathMap::notify_event` has no event-queue length check). The symmetric
    observer tracks `overflowObserved`. -/
def pathEventStepClean (st : PathEventState) : PathEventState :=
  if decide (st.pathsUsed < st.pathCap) then
    let nextEv := st.evLen + 1
    { st with
      pathsUsed := st.pathsUsed + 1
      evLen := nextEv
      overflowObserved := st.overflowObserved || decide (st.evMax < nextEv) }
  else
    { st with
      overflowObserved := st.overflowObserved || decide (st.evMax < st.evLen) }

/-- Reverted H2 step (`CVE-2026-12707`): emits `ReusedSourceConnectionId`
    unconditionally before `insert_path`, growing `evLen` beyond `evMax`
    with the identical violation observer expression. -/
def pathEventStepReverted (st : PathEventState) : PathEventState :=
  let nextEv := st.evLen + 1
  { st with
    evLen := nextEv
    overflowObserved := st.overflowObserved || decide (st.evMax < nextEv) }

/-- Clean `ConstellationCore.Protocol.TransSys` for bounded path-event queuing. -/
def pathEventCleanSys (cap : Nat) : TransSys PathEventState :=
  { init := fun s =>
      s.pathsUsed = 0 ∧ s.pathCap = cap ∧ s.evLen = 0 ∧
      s.evMax = cap ∧ s.overflowObserved = false
    step := fun s s' =>
      s' = pathEventStepClean s ∨
      (s.evLen > 0 ∧ s' = { s with evLen := s.evLen - 1 }) }

/-- Reverted `TransSys` modeling pre-`0.29.3` eager path-event queuing. -/
def pathEventRevertedSys (cap : Nat) : TransSys PathEventState :=
  { init := fun s =>
      s.pathsUsed = 0 ∧ s.pathCap = cap ∧ s.evLen = 0 ∧
      s.evMax = cap ∧ s.overflowObserved = false
    step := fun s s' => s' = pathEventStepReverted s }

/-- RFC 9000 Section 5.1 `BoundedNonEmptyConnectionIdVecDeque::insert` guard
    (`quiche/src/cid.rs` / `Q07` / `M1`). Returns `(admitted, active_after)`. -/
def activeCidInsertCheck (activeCids cidLimit : Nat) : Bool × Nat :=
  if decide (2 ≤ cidLimit) && decide (activeCids < cidLimit) then
    (true, activeCids + 1)
  else
    (false, activeCids)

/-- Guarded path-event admission helper matching `Q02` (`verify_quiche82_z3.py`). -/
def pathEventAdmitCount (qLen qMax : Nat) : Nat :=
  if decide (qLen < qMax) then qLen + 1 else qLen

end QuicheCodeCert.Spec.QuicCidLifecycle
