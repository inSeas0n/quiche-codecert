import QuicheCodeCert.BugInjection.Historical.H1.Witness
open QuicheCodeCert.Spec.QuicCidLifecycle
open QuicheCodeCert.BugInjection.Historical.H1
-- Must fail: reverted H1 step does NOT decrease snapshot length on self-retirement.
theorem neg_01_false :
    (retireStepReverted h1WitnessState).remaining.length < h1WitnessState.remaining.length := by
  decide
