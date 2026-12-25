import QuicheCodeCert.BugInjection.Historical.H6.Witness

namespace QuicheCodeCert.BugInjection.Historical.H6

open ConstellationCore.Protocol
open QuicheCodeCert.Spec.CidIterFfiSafety

theorem h6Init_is_init : (cidIterRevertedSys 1 10).init h6Init :=
  ⟨rfl, rfl⟩

theorem h6AfterNext_reachable : Reachable (cidIterRevertedSys 1 10) h6AfterNext := by
  apply Reachable.step (s := h6Init)
  · exact Reachable.init h6Init_is_init
  · exact ⟨1, 16, by decide, rfl⟩

theorem h6AfterNext_uaf_true : h6AfterNext.uafObserved = true := rfl

theorem h6_direct_uaf_witness :
    ffiUafOccurs (cidIterNextReverted h6Init.iter 1 16).2 :=
  ⟨rfl, Or.inl rfl⟩

end QuicheCodeCert.BugInjection.Historical.H6
