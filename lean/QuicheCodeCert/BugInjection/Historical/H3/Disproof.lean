import QuicheCodeCert.Spec.SecuritySpec
import QuicheCodeCert.BugInjection.Historical.H3.NonVacuity

namespace QuicheCodeCert.BugInjection.Historical.H3

open QuicheCodeCert.Spec.H3QpackBudget
open QuicheCodeCert.Spec.SecuritySpec

/-- Operational reachability disproof of `H3DgramFlowBufferSpec` for reverted `CVE-2026-12708`. -/
theorem buggy_not_safe : ¬ H3DgramFlowBufferSpec (pendingDgramRevertedSys 2) := by
  intro hSafe
  have hInv := hSafe h3Step3 h3Step3_reachable
  exact Bool.noConfusion (hInv.2.symm.trans h3Step3_overflows.2)

end QuicheCodeCert.BugInjection.Historical.H3
