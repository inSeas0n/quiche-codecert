import Vendor.ConstellationCoreSingle
import QuicheCodeCert.Spec.CongestionAckGuard
import QuicheCodeCert.Spec.SecuritySpec

namespace QuicheCodeCert.Proofs.CongestionAckGuard

open ConstellationCore.CertComb
open QuicheCodeCert.Spec.CongestionAckGuard
open QuicheCodeCert.Spec.SecuritySpec

/-- P3/H5 (`CVE-2025-4820`): Whenever incoming ACK ranges contain the skipped packet
    number `sp`, `processAckWithSkipGuard` rejects the ACK (`false`) with zero CWND growth. -/
theorem processAckWithSkipGuard_safe : OptimisticAckGuardSpec processAckWithSkipGuard := by
  intro ranges sp delta hHit
  show (if ackRangesContainSkip ranges sp = true then (false, 0) else (true, delta)) = (false, 0)
  rw [hHit]
  rfl

/-- `ackRangeContains r pn = true` implies `r.lo ≤ pn ∧ pn < r.hi`. -/
theorem ackRangeContains_sound (r : AckRange) (pn : Nat)
    (h : ackRangeContains r pn = true) : r.lo ≤ pn ∧ pn < r.hi := by
  unfold ackRangeContains at h
  exact ⟨of_decide_eq_true (bool_and_left h), of_decide_eq_true (bool_and_right h)⟩

/-- Soundness of singleton ACK range covering `skipPn`. -/
theorem ackRangesContainSkip_head (r : AckRange) (rs : List AckRange) (sp : Nat)
    (hLo : r.lo ≤ sp) (hHi : sp < r.hi) :
    ackRangesContainSkip (r :: rs) sp = true := by
  unfold ackRangesContainSkip ackRangeContains
  rw [decide_eq_true hLo, decide_eq_true hHi]
  rfl

/-- Scalar optimistic-ACK guard (`Q05`): acknowledging `ackedPn = skippedPn` yields `(false, 0)`. -/
theorem optimisticAckCwndDelta_zero_on_skip (ackedPn skippedPn proposedDelta : Nat)
    (hEq : ackedPn = skippedPn) :
    optimisticAckCwndDelta ackedPn skippedPn proposedDelta = (false, 0) := by
  unfold optimisticAckCwndDelta
  rw [decide_eq_true hEq]
  rfl

end QuicheCodeCert.Proofs.CongestionAckGuard
