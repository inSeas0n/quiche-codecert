import QuicheCodeCert

namespace QuicheCodeCert.Challenge

open ConstellationCore.Protocol
open ConstellationCore.ByteSec
open ConstellationCore.WireJson
open QuicheCodeCert.Spec.QuicCidLifecycle
open QuicheCodeCert.Spec.H3QpackBudget
open QuicheCodeCert.Spec.CongestionAckGuard
open QuicheCodeCert.Spec.CidIterFfiSafety
open QuicheCodeCert.Spec.SecuritySpec
open QuicheCodeCert.Spec.VectorSchema
open QuicheCodeCert.Proofs.QuicCidLifecycle
open QuicheCodeCert.Proofs.H3QpackBudget
open QuicheCodeCert.Proofs.CongestionAckGuard
open QuicheCodeCert.Proofs.CidIterFfiSafety
open QuicheCodeCert.Proofs.Compositional
open QuicheCodeCert.BugInjection

-- Headline theorem restatements (Palomar Challenge.lean)
example : RetireCidDrainSpec retireSnapshotStep := retireSnapshotStep_safe
example (cap : Nat) : PathEventQueueSpec (pathEventCleanSys cap) := pathEventCleanSys_safe cap
example (cap : Nat) : H3DgramFlowBufferSpec (pendingDgramCleanSys cap) := pendingDgramCleanSys_safe cap
example : H3QpackFieldBudgetSpec qpackFieldSectionAllowed := qpackFieldSectionAllowed_safe
example : OptimisticAckGuardSpec processAckWithSkipGuard := processAckWithSkipGuard_safe
example (n l : Nat) : CidIterFfiLifetimeSpec (cidIterCleanSys n l) := cidIterCleanSys_safe n l
example : ActiveCidLimitSpec activeCidInsertCheck := activeCidInsertCheck_safe
example : H3HeadersEarlyLimitSpec h3HeadersFrameLenAllowed := h3HeadersFrameLenAllowed_safe
example (p d n l : Nat) :
    RetireCidDrainSpec retireSnapshotStep ∧
    PathEventQueueSpec (pathEventCleanSys p) ∧
    H3DgramFlowBufferSpec (pendingDgramCleanSys d) ∧
    H3QpackFieldBudgetSpec qpackFieldSectionAllowed ∧
    OptimisticAckGuardSpec processAckWithSkipGuard ∧
    CidIterFfiLifetimeSpec (cidIterCleanSys n l) ∧
    ActiveCidLimitSpec activeCidInsertCheck ∧
    H3HeadersEarlyLimitSpec h3HeadersFrameLenAllowed :=
  quiche_all_eight_tier1_specs_hold p d n l
example (t1 r v : Nat) : AntiGoodhartDualTcbSpec t1 r v := antiGoodhart_dual_tcb_dominance t1 r v
example : allGoldenVectors.length = 160 := allGoldenVectors_length
example : ¬ RetireCidDrainSpec Historical.H1.retireStepReverted := Historical.H1.buggy_not_safe
example : ¬ PathEventQueueSpec (pathEventRevertedSys 2) := Historical.H2.buggy_not_safe
example : ¬ H3DgramFlowBufferSpec (pendingDgramRevertedSys 2) := Historical.H3.buggy_not_safe
example : ¬ H3QpackFieldBudgetSpec Historical.H4.qpackFieldSectionAllowedReverted := Historical.H4.buggy_not_safe
example : ¬ OptimisticAckGuardSpec Historical.H5.processAckReverted := Historical.H5.buggy_not_safe
example : ¬ CidIterFfiLifetimeSpec (cidIterRevertedSys 1 10) := Historical.H6.buggy_not_safe
example : ¬ ActiveCidLimitSpec Mutants.M1.activeCidInsertReverted := Mutants.M1.buggy_not_safe
example : ¬ H3HeadersEarlyLimitSpec Mutants.M2.h3HeadersFrameLenReverted := Mutants.M2.buggy_not_safe

end QuicheCodeCert.Challenge

/-- info: 'QuicheCodeCert.Proofs.QuicCidLifecycle.retireSnapshotStep_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms QuicheCodeCert.Proofs.QuicCidLifecycle.retireSnapshotStep_safe

/-- info: 'QuicheCodeCert.Proofs.QuicCidLifecycle.retireSnapshotRun_drains' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms QuicheCodeCert.Proofs.QuicCidLifecycle.retireSnapshotRun_drains

/-- info: 'QuicheCodeCert.Proofs.QuicCidLifecycle.retireQueueDec_strict_lt' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms QuicheCodeCert.Proofs.QuicCidLifecycle.retireQueueDec_strict_lt

/-- info: 'QuicheCodeCert.Proofs.QuicCidLifecycle.pathEventCleanSys_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms QuicheCodeCert.Proofs.QuicCidLifecycle.pathEventCleanSys_safe

/-- info: 'QuicheCodeCert.Proofs.QuicCidLifecycle.pathEventAdmitCount_le' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms QuicheCodeCert.Proofs.QuicCidLifecycle.pathEventAdmitCount_le

/-- info: 'QuicheCodeCert.Proofs.QuicCidLifecycle.activeCidInsertCheck_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms QuicheCodeCert.Proofs.QuicCidLifecycle.activeCidInsertCheck_safe

/-- info: 'QuicheCodeCert.Proofs.H3QpackBudget.pendingDgramCleanSys_safe' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms QuicheCodeCert.Proofs.H3QpackBudget.pendingDgramCleanSys_safe

/-- info: 'QuicheCodeCert.Proofs.H3QpackBudget.dgramBufferPushCount_le' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms QuicheCodeCert.Proofs.H3QpackBudget.dgramBufferPushCount_le

/-- info: 'QuicheCodeCert.Proofs.H3QpackBudget.dgramFlowIdValid_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms QuicheCodeCert.Proofs.H3QpackBudget.dgramFlowIdValid_sound

/-- info: 'QuicheCodeCert.Proofs.H3QpackBudget.qpackFieldSectionAllowed_safe' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms QuicheCodeCert.Proofs.H3QpackBudget.qpackFieldSectionAllowed_safe

/-- info: 'QuicheCodeCert.Proofs.H3QpackBudget.h3QpackMemoryAllowed_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms QuicheCodeCert.Proofs.H3QpackBudget.h3QpackMemoryAllowed_sound

/-- info: 'QuicheCodeCert.Proofs.H3QpackBudget.h3HeadersFrameLenAllowed_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms QuicheCodeCert.Proofs.H3QpackBudget.h3HeadersFrameLenAllowed_safe

/-- info: 'QuicheCodeCert.Proofs.H3QpackBudget.qpackEvictInsertAllowed_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms QuicheCodeCert.Proofs.H3QpackBudget.qpackEvictInsertAllowed_sound

/-- info: 'QuicheCodeCert.Proofs.H3QpackBudget.h3BlockedStreamsMul_safe' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms QuicheCodeCert.Proofs.H3QpackBudget.h3BlockedStreamsMul_safe

/-- info: 'QuicheCodeCert.Proofs.CongestionAckGuard.processAckWithSkipGuard_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms QuicheCodeCert.Proofs.CongestionAckGuard.processAckWithSkipGuard_safe

/-- info: 'QuicheCodeCert.Proofs.CongestionAckGuard.ackRangeContains_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms QuicheCodeCert.Proofs.CongestionAckGuard.ackRangeContains_sound

/-- info: 'QuicheCodeCert.Proofs.CongestionAckGuard.optimisticAckCwndDelta_zero_on_skip' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms QuicheCodeCert.Proofs.CongestionAckGuard.optimisticAckCwndDelta_zero_on_skip

/-- info: 'QuicheCodeCert.Proofs.CidIterFfiSafety.cidIterNextClean_zero_uaf' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms QuicheCodeCert.Proofs.CidIterFfiSafety.cidIterNextClean_zero_uaf

/-- info: 'QuicheCodeCert.Proofs.CidIterFfiSafety.cidIterCleanSys_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms QuicheCodeCert.Proofs.CidIterFfiSafety.cidIterCleanSys_safe

/-- info: 'QuicheCodeCert.Proofs.CidIterFfiSafety.cidIterNextClean_slice_in_bounds' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms QuicheCodeCert.Proofs.CidIterFfiSafety.cidIterNextClean_slice_in_bounds

/-- info: 'QuicheCodeCert.Proofs.Compositional.quiche_all_eight_tier1_specs_hold' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms QuicheCodeCert.Proofs.Compositional.quiche_all_eight_tier1_specs_hold

/-- info: 'QuicheCodeCert.Proofs.Compositional.quiche_joint_reachability_safe' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms QuicheCodeCert.Proofs.Compositional.quiche_joint_reachability_safe

/-- info: 'QuicheCodeCert.Proofs.Compositional.antiGoodhart_dual_tcb_dominance' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms QuicheCodeCert.Proofs.Compositional.antiGoodhart_dual_tcb_dominance

/-- info: 'QuicheCodeCert.Proofs.Compositional.quiche_h3_header_and_json_crlf_hygiene' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms QuicheCodeCert.Proofs.Compositional.quiche_h3_header_and_json_crlf_hygiene

/-- info: 'QuicheCodeCert.Spec.VectorSchema.allGoldenVectors_length' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms QuicheCodeCert.Spec.VectorSchema.allGoldenVectors_length

/-- info: 'QuicheCodeCert.Spec.VectorSchema.allGoldenVectors_accept_count' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms QuicheCodeCert.Spec.VectorSchema.allGoldenVectors_accept_count

/-- info: 'QuicheCodeCert.Spec.VectorSchema.allGoldenVectors_reject_count' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms QuicheCodeCert.Spec.VectorSchema.allGoldenVectors_reject_count

/-- info: 'QuicheCodeCert.BugInjection.Historical.H1.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms QuicheCodeCert.BugInjection.Historical.H1.buggy_not_safe

/-- info: 'QuicheCodeCert.BugInjection.Historical.H2.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms QuicheCodeCert.BugInjection.Historical.H2.buggy_not_safe

/-- info: 'QuicheCodeCert.BugInjection.Historical.H3.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms QuicheCodeCert.BugInjection.Historical.H3.buggy_not_safe

/-- info: 'QuicheCodeCert.BugInjection.Historical.H4.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms QuicheCodeCert.BugInjection.Historical.H4.buggy_not_safe

/-- info: 'QuicheCodeCert.BugInjection.Historical.H5.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms QuicheCodeCert.BugInjection.Historical.H5.buggy_not_safe

/-- info: 'QuicheCodeCert.BugInjection.Historical.H6.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms QuicheCodeCert.BugInjection.Historical.H6.buggy_not_safe

/-- info: 'QuicheCodeCert.BugInjection.Mutants.M1.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms QuicheCodeCert.BugInjection.Mutants.M1.buggy_not_safe

/-- info: 'QuicheCodeCert.BugInjection.Mutants.M2.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms QuicheCodeCert.BugInjection.Mutants.M2.buggy_not_safe

/-- info: 'QuicheCodeCert.BugInjection.all_eight_reversions_disproved' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms QuicheCodeCert.BugInjection.all_eight_reversions_disproved
