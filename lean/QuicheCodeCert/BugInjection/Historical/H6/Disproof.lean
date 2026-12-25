import QuicheCodeCert.Spec.SecuritySpec
import QuicheCodeCert.BugInjection.Historical.H6.NonVacuity

namespace QuicheCodeCert.BugInjection.Historical.H6

open QuicheCodeCert.Spec.CidIterFfiSafety
open QuicheCodeCert.Spec.SecuritySpec

/-- Operational reachability disproof of `CidIterFfiLifetimeSpec` for reverted `CVE-2026-11941`. -/
theorem buggy_not_safe : ¬ CidIterFfiLifetimeSpec (cidIterRevertedSys 1 10) := by
  intro hSafe
  have hFalse := hSafe h6AfterNext h6AfterNext_reachable
  exact Bool.noConfusion (hFalse.symm.trans h6AfterNext_uaf_true)

end QuicheCodeCert.BugInjection.Historical.H6
