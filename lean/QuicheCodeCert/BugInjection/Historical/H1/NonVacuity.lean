import QuicheCodeCert.BugInjection.Historical.H1.Witness

namespace QuicheCodeCert.BugInjection.Historical.H1

open QuicheCodeCert.Spec.QuicCidLifecycle

theorem witness_nonempty : 0 < h1WitnessState.remaining.length := by decide

theorem clean_step_decreases :
    (retireSnapshotStep h1WitnessState).remaining.length < h1WitnessState.remaining.length := by
  decide

theorem reverted_step_stalls :
    (retireStepReverted h1WitnessState).remaining.length = h1WitnessState.remaining.length := rfl

end QuicheCodeCert.BugInjection.Historical.H1
