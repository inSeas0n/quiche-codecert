import QuicheCodeCert.BugInjection.Historical.H2.Witness

namespace QuicheCodeCert.BugInjection.Historical.H2

open ConstellationCore.Protocol
open QuicheCodeCert.Spec.QuicCidLifecycle

theorem h2Init_is_init : (pathEventRevertedSys 2).init h2Init :=
  ⟨rfl, rfl, rfl, rfl, rfl⟩

theorem h2Step3_reachable : Reachable (pathEventRevertedSys 2) h2Step3 := by
  apply Reachable.step (s := h2Step2)
  · apply Reachable.step (s := h2Step1)
    · apply Reachable.step (s := h2Init)
      · exact Reachable.init h2Init_is_init
      · rfl
    · rfl
  · rfl

theorem h2Step3_overflows : h2Step3.evMax < h2Step3.evLen ∧ h2Step3.overflowObserved = true := by
  decide

end QuicheCodeCert.BugInjection.Historical.H2
