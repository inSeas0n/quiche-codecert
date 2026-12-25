import Vendor.ConstellationCoreSingle
import QuicheCodeCert.Spec.SecuritySpec
import QuicheCodeCert.Proofs.QuicCidLifecycle
import QuicheCodeCert.Proofs.H3QpackBudget
import QuicheCodeCert.Proofs.CongestionAckGuard
import QuicheCodeCert.Proofs.CidIterFfiSafety

namespace QuicheCodeCert.Proofs.Compositional

open ConstellationCore.Protocol
open ConstellationCore.ByteSec
open ConstellationCore.WireJson
open QuicheCodeCert.Spec.QuicCidLifecycle
open QuicheCodeCert.Spec.H3QpackBudget
open QuicheCodeCert.Spec.CongestionAckGuard
open QuicheCodeCert.Spec.CidIterFfiSafety
open QuicheCodeCert.Spec.SecuritySpec
open QuicheCodeCert.Proofs.QuicCidLifecycle
open QuicheCodeCert.Proofs.H3QpackBudget
open QuicheCodeCert.Proofs.CongestionAckGuard
open QuicheCodeCert.Proofs.CidIterFfiSafety

/-- P5 (`Q09`): All eight Tier-1 security specifications across Pillars P1–P4 hold
    simultaneously for the verified `cloudflare/quiche@0.30.2` models. -/
theorem quiche_all_eight_tier1_specs_hold (pathCap dgramCap totalCids ownerLife : Nat) :
    RetireCidDrainSpec retireSnapshotStep ∧
    PathEventQueueSpec (pathEventCleanSys pathCap) ∧
    H3DgramFlowBufferSpec (pendingDgramCleanSys dgramCap) ∧
    H3QpackFieldBudgetSpec qpackFieldSectionAllowed ∧
    OptimisticAckGuardSpec processAckWithSkipGuard ∧
    CidIterFfiLifetimeSpec (cidIterCleanSys totalCids ownerLife) ∧
    ActiveCidLimitSpec activeCidInsertCheck ∧
    H3HeadersEarlyLimitSpec h3HeadersFrameLenAllowed :=
  ⟨retireSnapshotStep_safe,
   pathEventCleanSys_safe pathCap,
   pendingDgramCleanSys_safe dgramCap,
   qpackFieldSectionAllowed_safe,
   processAckWithSkipGuard_safe,
   cidIterCleanSys_safe totalCids ownerLife,
   activeCidInsertCheck_safe,
   h3HeadersFrameLenAllowed_safe⟩

/-- P5 (`Q09` joint operational reachability): Simultaneous reachable states across
    `pathEventCleanSys`, `pendingDgramCleanSys`, and `cidIterCleanSys` exhibit zero
    queue overflow, zero datagram buffer overflow, and zero C-FFI use-after-free. -/
theorem quiche_joint_reachability_safe
    (pathCap dgramCap totalCids ownerLife : Nat)
    (sp : PathEventState) (sd : PendingDgramState) (sf : CidIterLifecycle)
    (hp : Reachable (pathEventCleanSys pathCap) sp)
    (hd : Reachable (pendingDgramCleanSys dgramCap) sd)
    (hf : Reachable (cidIterCleanSys totalCids ownerLife) sf) :
    sp.evLen ≤ sp.evMax ∧ sp.overflowObserved = false ∧
    sd.buffered ≤ sd.cap ∧ sd.overflowObserved = false ∧
    sf.uafObserved = false := by
  have h1 := pathEventCleanSys_safe pathCap sp hp
  have h2 := pendingDgramCleanSys_safe dgramCap sd hd
  have h3 := cidIterCleanSys_safe totalCids ownerLife sf hf
  exact ⟨h1.1, h1.2, h2.1, h2.2, h3⟩

/-- P5 (`Q10`): Anti-Goodhart Dual-TCB dominance — satisfying the 5% Tier-1 boundary
    (`20 * t1 ≤ t1 + ownedRest`) excluding vendored canon strictly implies satisfying
    the inclusive 5-strata boundary (`20 * t1 ≤ t1 + ownedRest + vendor`). -/
theorem antiGoodhart_dual_tcb_dominance (t1 ownedRest vendor : Nat) :
    AntiGoodhartDualTcbSpec t1 ownedRest vendor := by
  intro hOwned
  exact Nat.le_trans hOwned (Nat.le_add_right (t1 + ownedRest) vendor)

/-- P5 (`ConstellationCore` `ByteSec` + `WireJson` bridge): Sanitized HTTP/3 header
    values reject CRLF injection (`headerSanitized_rejects_smuggling`) and JSON golden
    vector escaping preserves raw-CRLF-free output (`escapeJsonChars_noRawCrLf`). -/
theorem quiche_h3_header_and_json_crlf_hygiene
    (pfx sfx : List Nat) (cs : List Char) :
    headerSanitized (pfx ++ 13 :: 10 :: sfx) = false ∧
    noRawCrLfChars (escapeJsonChars cs) = true :=
  ⟨headerSanitized_rejects_smuggling pfx sfx, escapeJsonChars_noRawCrLf cs⟩

end QuicheCodeCert.Proofs.Compositional
