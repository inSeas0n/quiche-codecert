import QuicheCodeCert.Spec.QuicCidLifecycle

namespace QuicheCodeCert.BugInjection.Historical.H1

open QuicheCodeCert.Spec.QuicCidLifecycle

/-- Reverted pre-`0.24.5` (`CVE-2025-7054`) `RETIRE_CONNECTION_ID` loop step:
    when `seq == activeDcidSeq`, `continue` leaves the element at the front of the
    pending set so `remaining` does not shrink. -/
def retireStepReverted (st : RetireSnapshotState) : RetireSnapshotState :=
  match st.remaining with
  | [] => st
  | seq :: rest =>
    if decide (seq = st.activeDcidSeq) then
      { st with skippedSelf := st.skippedSelf + 1 }
    else
      { st with remaining := rest, emitted := st.emitted + 1 }

/-- Concrete `W1` counterexample witness (`pend = 1`, `seq == activeDcidSeq == 0`). -/
def h1WitnessState : RetireSnapshotState :=
  { remaining := [0], activeDcidSeq := 0, emitted := 0, skippedSelf := 0 }

end QuicheCodeCert.BugInjection.Historical.H1
