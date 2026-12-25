import QuicheCodeCert.BugInjection.Historical.H3.Witness

namespace QuicheCodeCert.BugInjection.Historical.H3

open ConstellationCore.Protocol
open QuicheCodeCert.Spec.H3QpackBudget

theorem h3Init_is_init : (pendingDgramRevertedSys 2).init h3Init :=
  ⟨rfl, rfl, rfl⟩

theorem h3Step3_reachable : Reachable (pendingDgramRevertedSys 2) h3Step3 := by
  apply Reachable.step (s := h3Step2)
  · apply Reachable.step (s := h3Step1)
    · apply Reachable.step (s := h3Init)
      · exact Reachable.init h3Init_is_init
      · exact ⟨0, rfl⟩
    · exact ⟨1, rfl⟩
  · exact ⟨2, rfl⟩

theorem h3Step3_overflows : h3Step3.cap < h3Step3.buffered ∧ h3Step3.overflowObserved = true := by
  decide

end QuicheCodeCert.BugInjection.Historical.H3
