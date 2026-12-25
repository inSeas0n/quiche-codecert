import QuicheCodeCert.Spec.QuicCidLifecycle

namespace QuicheCodeCert.BugInjection.Historical.H2

open QuicheCodeCert.Spec.QuicCidLifecycle

def h2Init : PathEventState :=
  { pathsUsed := 0, pathCap := 2, evLen := 0, evMax := 2, overflowObserved := false }

def h2Step1 : PathEventState := pathEventStepReverted h2Init
def h2Step2 : PathEventState := pathEventStepReverted h2Step1
def h2Step3 : PathEventState := pathEventStepReverted h2Step2

end QuicheCodeCert.BugInjection.Historical.H2
