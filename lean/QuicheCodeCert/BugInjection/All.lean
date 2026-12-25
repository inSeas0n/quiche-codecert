import QuicheCodeCert.BugInjection.Historical.H1.Disproof
import QuicheCodeCert.BugInjection.Historical.H2.Disproof
import QuicheCodeCert.BugInjection.Historical.H3.Disproof
import QuicheCodeCert.BugInjection.Historical.H4.Disproof
import QuicheCodeCert.BugInjection.Historical.H5.Disproof
import QuicheCodeCert.BugInjection.Historical.H6.Disproof
import QuicheCodeCert.BugInjection.Mutants.M1.Disproof
import QuicheCodeCert.BugInjection.Mutants.M2.Disproof

namespace QuicheCodeCert.BugInjection

open QuicheCodeCert.Spec.SecuritySpec
open QuicheCodeCert.Spec.QuicCidLifecycle
open QuicheCodeCert.Spec.H3QpackBudget
open QuicheCodeCert.Spec.CidIterFfiSafety

/-- Master non-vacuity theorem: all 8 injected bugs (`H1`–`H6` historical CVEs +
    `M1`–`M2` security mutants) are machine-checked disproofs of Tier-1 specs. -/
theorem all_eight_reversions_disproved :
    (¬ RetireCidDrainSpec Historical.H1.retireStepReverted) ∧
    (¬ PathEventQueueSpec (pathEventRevertedSys 2)) ∧
    (¬ H3DgramFlowBufferSpec (pendingDgramRevertedSys 2)) ∧
    (¬ H3QpackFieldBudgetSpec Historical.H4.qpackFieldSectionAllowedReverted) ∧
    (¬ OptimisticAckGuardSpec Historical.H5.processAckReverted) ∧
    (¬ CidIterFfiLifetimeSpec (cidIterRevertedSys 1 10)) ∧
    (¬ ActiveCidLimitSpec Mutants.M1.activeCidInsertReverted) ∧
    (¬ H3HeadersEarlyLimitSpec Mutants.M2.h3HeadersFrameLenReverted) :=
  ⟨Historical.H1.buggy_not_safe,
   Historical.H2.buggy_not_safe,
   Historical.H3.buggy_not_safe,
   Historical.H4.buggy_not_safe,
   Historical.H5.buggy_not_safe,
   Historical.H6.buggy_not_safe,
   Mutants.M1.buggy_not_safe,
   Mutants.M2.buggy_not_safe⟩

end QuicheCodeCert.BugInjection
