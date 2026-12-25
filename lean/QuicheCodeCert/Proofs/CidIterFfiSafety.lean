import Vendor.ConstellationCoreSingle
import QuicheCodeCert.Spec.CidIterFfiSafety
import QuicheCodeCert.Spec.SecuritySpec

namespace QuicheCodeCert.Proofs.CidIterFfiSafety

open ConstellationCore.Protocol
open ConstellationCore.ByteSec
open QuicheCodeCert.Spec.CidIterFfiSafety
open QuicheCodeCert.Spec.SecuritySpec

/-- P4/H6 (`CVE-2026-11941` / `Q06`): Under the C-FFI caller contract (`useTick ≤ st.ownerLife`,
    i.e., pointer read before `quiche_connection_id_iter_free`), `cidIterNextClean` never
    produces an immediate-return use-after-free. -/
theorem cidIterNextClean_zero_uaf (st : CidIterFfiState) (useTick cidLen : Nat)
    (hCaller : useTick ≤ st.ownerLife) :
    ¬ ffiUafOccurs (cidIterNextClean st useTick cidLen).2 := by
  intro hUaf
  unfold cidIterNextClean at hUaf
  cases hAlive : st.ownerAlive with
  | false =>
    rw [hAlive] at hUaf
    exact Bool.noConfusion hUaf.1
  | true =>
    rw [hAlive] at hUaf
    cases hIdx : decide (st.index < st.totalCids) with
    | false =>
      rw [hIdx] at hUaf
      exact Bool.noConfusion hUaf.1
    | true =>
      rw [hIdx] at hUaf
      cases hUaf.2 with
      | inl hDead => exact Bool.noConfusion hDead
      | inr hOutlived => exact Nat.not_lt.mpr hCaller hOutlived

/-- Helper: `cidIterStepClean` preserves `uafObserved = false` under the caller contract. -/
theorem cidIterStepClean_preserves (s : CidIterLifecycle) (useTick cidLen : Nat)
    (hCaller : useTick ≤ s.iter.ownerLife) (hInv : s.uafObserved = false) :
    (cidIterStepClean s useTick cidLen).uafObserved = false := by
  unfold cidIterStepClean cidIterNextClean
  cases hAlive : s.iter.ownerAlive with
  | false =>
    show (s.uafObserved || false) = false
    rw [hInv]; rfl
  | true =>
    cases hIdx : decide (s.iter.index < s.iter.totalCids) with
    | false =>
      show (s.uafObserved || false) = false
      rw [hInv]; rfl
    | true =>
      have hNotLt : decide (s.iter.ownerLife < useTick) = false :=
        decide_eq_false (Nat.not_lt.mpr hCaller)
      show (s.uafObserved || (true && (!true || decide (s.iter.ownerLife < useTick)))) = false
      rw [hInv, hNotLt]
      rfl

/-- P4/H6 (`CVE-2026-11941`): Operational reachability of `cidIterCleanSys` guarantees
    `uafObserved = false` across arbitrary sequences of contract-respecting `next` and `free` calls. -/
theorem cidIterCleanSys_safe (totalCids ownerLife : Nat) :
    CidIterFfiLifetimeSpec (cidIterCleanSys totalCids ownerLife) :=
  inv_holds_all_reachable (cidIterCleanSys totalCids ownerLife)
    (fun st => st.uafObserved = false)
    ⟨fun _ hInit => hInit.2,
     fun s1 _ hInv hStep => by
       cases hStep with
       | inl hNext =>
         cases hNext with
         | intro t hRest =>
           cases hRest with
           | intro len hPair =>
             rw [hPair.2]
             exact cidIterStepClean_preserves s1 t len hPair.1 hInv
       | inr hFree =>
         rw [hFree]
         exact hInv⟩

/-- Every borrowed slice returned by `cidIterNextClean` satisfies
    `ConstellationCore.ByteSec.noOverflowWindow` (`sliceOff + sliceLen ≤ backingCap`). -/
theorem cidIterNextClean_slice_in_bounds (st : CidIterFfiState) (useTick cidLen : Nat) :
    noOverflowWindow
      (cidIterNextClean st useTick cidLen).2.sliceOff
      (cidIterNextClean st useTick cidLen).2.sliceLen
      (cidIterNextClean st useTick cidLen).2.backingCap := by
  apply sliceInBounds_sound
  unfold cidIterNextClean sliceInBounds
  cases hAlive : st.ownerAlive with
  | false => rfl
  | true =>
    cases hIdx : decide (st.index < st.totalCids) with
    | false => rfl
    | true =>
      show decide (0 + cidLen ≤ cidLen) = true
      rw [Nat.zero_add]
      exact decide_eq_true (Nat.le_refl cidLen)

end QuicheCodeCert.Proofs.CidIterFfiSafety
