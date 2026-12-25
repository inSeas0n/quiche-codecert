import Vendor.ConstellationCoreSingle

namespace QuicheCodeCert.Spec.CidIterFfiSafety

open ConstellationCore.ByteSec
open ConstellationCore.Protocol

/-- Ownership-borrowing C-FFI iterator state modeling `ConnectionIdIter<'a>`
    (`quiche/src/ffi.rs`, `CVE-2026-11941`).
    `ownerLife` is the lifetime tick until `quiche_connection_id_iter_free` is called. -/
structure CidIterFfiState where
  totalCids : Nat
  index : Nat
  ownerAlive : Bool
  ownerLife : Nat
  deriving Repr, DecidableEq

/-- Result returned by `quiche_connection_id_iter_next` / `quiche_conn_retired_scid_iter`. -/
structure FfiBorrowResult where
  ptrReturned : Bool
  ownerAliveAtUse : Bool
  sliceLife : Nat
  ownerLife : Nat
  sliceOff : Nat
  sliceLen : Nat
  backingCap : Nat
  deriving Repr, DecidableEq

/-- Use-after-free detector predicate (`Q06` / `verify_quiche82_z3.py`):
    a UAF occurs if a pointer is returned while the owner is dead or outlived. -/
def ffiUafOccurs (r : FfiBorrowResult) : Prop :=
  r.ptrReturned = true ∧ (r.ownerAliveAtUse = false ∨ r.ownerLife < r.sliceLife)

/-- Clean patched `quiche_connection_id_iter_next` (`0.29.2+` / `0.30.2`):
    borrows directly from `iter.cids.get(iter.index)` while `iter` owns the buffer,
    so `ownerAliveAtUse = true` and `ownerLife = st.ownerLife` (no runtime inspection
    of future caller `useTick`, which belongs strictly to the C caller lifetime contract). -/
def cidIterNextClean
    (st : CidIterFfiState) (useTick cidLen : Nat) : CidIterFfiState × FfiBorrowResult :=
  if st.ownerAlive && decide (st.index < st.totalCids) then
    ({ st with index := st.index + 1 },
     { ptrReturned := true
       ownerAliveAtUse := true
       sliceLife := useTick
       ownerLife := st.ownerLife
       sliceOff := 0
       sliceLen := cidLen
       backingCap := cidLen })
  else
    (st,
     { ptrReturned := false
       ownerAliveAtUse := st.ownerAlive
       sliceLife := 0
       ownerLife := st.ownerLife
       sliceOff := 0
       sliceLen := 0
       backingCap := 0 })

/-- Reverted H6 `quiche_connection_id_iter_next` (`< 0.29.2`, `CVE-2026-11941`):
    clones an owned `ConnectionId` whose backing `Vec<u8>` is dropped at the end
    of the FFI function scope (`ownerAliveAtUse := false`, `ownerLife := 0`). -/
def cidIterNextReverted
    (st : CidIterFfiState) (useTick cidLen : Nat) : CidIterFfiState × FfiBorrowResult :=
  if st.ownerAlive && decide (st.index < st.totalCids) then
    ({ st with index := st.index + 1 },
     { ptrReturned := true
       ownerAliveAtUse := false
       sliceLife := useTick
       ownerLife := 0
       sliceOff := 0
       sliceLen := cidLen
       backingCap := cidLen })
  else
    (st,
     { ptrReturned := false
       ownerAliveAtUse := false
       sliceLife := 0
       ownerLife := 0
       sliceOff := 0
       sliceLen := 0
       backingCap := 0 })

/-- Operational `TransSys` tracking C-FFI CID iterator lifetime safety across
    `next` and `free` transitions with a symmetric `uafObserved` observer. -/
structure CidIterLifecycle where
  iter : CidIterFfiState
  uafObserved : Bool
  deriving Repr, DecidableEq

def cidIterStepClean (s : CidIterLifecycle) (useTick cidLen : Nat) : CidIterLifecycle :=
  let (nextIter, res) := cidIterNextClean s.iter useTick cidLen
  let bad := res.ptrReturned && (!res.ownerAliveAtUse || decide (res.ownerLife < res.sliceLife))
  { iter := nextIter, uafObserved := s.uafObserved || bad }

def cidIterStepReverted (s : CidIterLifecycle) (useTick cidLen : Nat) : CidIterLifecycle :=
  let (nextIter, res) := cidIterNextReverted s.iter useTick cidLen
  let bad := res.ptrReturned && (!res.ownerAliveAtUse || decide (res.ownerLife < res.sliceLife))
  { iter := nextIter, uafObserved := s.uafObserved || bad }

def cidIterCleanSys (totalCids ownerLife : Nat) : TransSys CidIterLifecycle :=
  { init := fun s =>
      s.iter = { totalCids := totalCids, index := 0, ownerAlive := true, ownerLife := ownerLife } ∧
      s.uafObserved = false
    step := fun s s' =>
      (∃ t len, t ≤ s.iter.ownerLife ∧ s' = cidIterStepClean s t len) ∨
      s' = { s with iter := { s.iter with ownerAlive := false } } }

def cidIterRevertedSys (totalCids ownerLife : Nat) : TransSys CidIterLifecycle :=
  { init := fun s =>
      s.iter = { totalCids := totalCids, index := 0, ownerAlive := true, ownerLife := ownerLife } ∧
      s.uafObserved = false
    step := fun s s' => ∃ t len, t ≤ s.iter.ownerLife ∧ s' = cidIterStepReverted s t len }

/-- Check that a borrowed C-FFI CID slice satisfies `ConstellationCore.ByteSec.sliceInBounds`. -/
def cidSliceInBounds (r : FfiBorrowResult) : Bool :=
  sliceInBounds r.sliceOff r.sliceLen r.backingCap

end QuicheCodeCert.Spec.CidIterFfiSafety
