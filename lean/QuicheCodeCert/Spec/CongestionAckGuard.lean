import Vendor.ConstellationCoreSingle

namespace QuicheCodeCert.Spec.CongestionAckGuard

/-- An inclusive-start, exclusive-end QUIC packet-number ACK range `[lo, hi)`
    matching `quiche::ranges::RangeSet` (`quiche/src/recovery/{congestion,gcongestion}/recovery.rs`). -/
structure AckRange where
  lo : Nat
  hi : Nat
  deriving Repr, DecidableEq

/-- Membership of packet number `pn` in half-open ACK range `[r.lo, r.hi)`. -/
def ackRangeContains (r : AckRange) (pn : Nat) : Bool :=
  decide (r.lo ≤ pn) && decide (pn < r.hi)

/-- Returns `true` iff any ACK range in `ranges` contains `skipPn`. -/
def ackRangesContainSkip : List AckRange → Nat → Bool
  | [], _ => false
  | r :: rs, skipPn => ackRangeContains r skipPn || ackRangesContainSkip rs skipPn

/-- Outcome of `detect_and_remove_acked_packets` in both `LegacyRecovery` and
    `GRecovery` (`CVE-2025-4820`, `quiche/src/recovery/{congestion,gcongestion}/recovery.rs`).
    Returns `(ackValid, cwndDelta)`: if `skipPn = some sp` and `ranges` covers `sp`,
    returns `(false, 0)` (`Err(Error::OptimisticAckDetected)` with strictly zero CWND inflation). -/
def processAckWithSkipGuard
    (ranges : List AckRange) (skipPn : Option Nat) (proposedCwndDelta : Nat) : Bool × Nat :=
  match skipPn with
  | none => (true, proposedCwndDelta)
  | some sp =>
    if ackRangesContainSkip ranges sp then
      (false, 0)
    else
      (true, proposedCwndDelta)

/-- Scalar optimistic-ACK guard matching `Q05` (`verify_quiche82_z3.py`). -/
def optimisticAckCwndDelta (ackedPn skippedPn proposedDelta : Nat) : Bool × Nat :=
  if decide (ackedPn = skippedPn) then
    (false, 0)
  else
    (true, proposedDelta)

end QuicheCodeCert.Spec.CongestionAckGuard
