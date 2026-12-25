import QuicheCodeCert.Spec.SecuritySpec
import QuicheCodeCert.BugInjection.Historical.H2.NonVacuity

namespace QuicheCodeCert.BugInjection.Historical.H2

open QuicheCodeCert.Spec.QuicCidLifecycle
open QuicheCodeCert.Spec.SecuritySpec

/-- Operational reachability disproof of `PathEventQueueSpec` for reverted `CVE-2026-12707`. -/
theorem buggy_not_safe : ¬ PathEventQueueSpec (pathEventRevertedSys 2) := by
  intro hSafe
  have hInv := hSafe h2Step3 h2Step3_reachable
  exact Bool.noConfusion (hInv.2.symm.trans h2Step3_overflows.2)

end QuicheCodeCert.BugInjection.Historical.H2
