import QuicheCodeCert.Spec.CongestionAckGuard

namespace QuicheCodeCert.BugInjection.Historical.H5

open QuicheCodeCert.Spec.CongestionAckGuard

/-- Reverted pre-`0.24.4` (`CVE-2025-4820`) ACK processor ignoring `skipPn`. -/
def processAckReverted
    (_ranges : List AckRange) (_skipPn : Option Nat) (proposedCwndDelta : Nat) : Bool × Nat :=
  (true, proposedCwndDelta)

def h5WitnessRanges : List AckRange := [{ lo := 42, hi := 43 }]
def h5WitnessSkipPn : Nat := 42
def h5WitnessDelta : Nat := 1200

end QuicheCodeCert.BugInjection.Historical.H5
