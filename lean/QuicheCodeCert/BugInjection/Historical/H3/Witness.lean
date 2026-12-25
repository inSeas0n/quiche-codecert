import QuicheCodeCert.Spec.H3QpackBudget

namespace QuicheCodeCert.BugInjection.Historical.H3

open QuicheCodeCert.Spec.H3QpackBudget

def h3Init : PendingDgramState :=
  { buffered := 0, cap := 2, overflowObserved := false }

def h3Step1 : PendingDgramState := pendingDgramPushReverted h3Init 0
def h3Step2 : PendingDgramState := pendingDgramPushReverted h3Step1 1
def h3Step3 : PendingDgramState := pendingDgramPushReverted h3Step2 2

end QuicheCodeCert.BugInjection.Historical.H3
