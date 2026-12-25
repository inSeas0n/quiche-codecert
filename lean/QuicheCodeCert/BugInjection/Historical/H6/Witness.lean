import QuicheCodeCert.Spec.CidIterFfiSafety

namespace QuicheCodeCert.BugInjection.Historical.H6

open QuicheCodeCert.Spec.CidIterFfiSafety

def h6Init : CidIterLifecycle :=
  { iter := { totalCids := 1, index := 0, ownerAlive := true, ownerLife := 10 }
    uafObserved := false }

def h6AfterNext : CidIterLifecycle := cidIterStepReverted h6Init 1 16

end QuicheCodeCert.BugInjection.Historical.H6
