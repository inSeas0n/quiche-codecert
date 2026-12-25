import QuicheCodeCert.Spec.SecuritySpec
import QuicheCodeCert.BugInjection.Historical.H1.NonVacuity

namespace QuicheCodeCert.BugInjection.Historical.H1

open QuicheCodeCert.Spec.SecuritySpec

/-- Disproof of `RetireCidDrainSpec` for reverted pre-`0.24.5` `CVE-2025-7054`. -/
theorem buggy_not_safe : ¬ RetireCidDrainSpec retireStepReverted := by
  intro hSafe
  have hlt := hSafe h1WitnessState witness_nonempty
  exact Nat.lt_irrefl 1 hlt

end QuicheCodeCert.BugInjection.Historical.H1
