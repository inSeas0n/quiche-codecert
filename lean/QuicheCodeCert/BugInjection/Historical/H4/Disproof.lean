import QuicheCodeCert.Spec.SecuritySpec
import QuicheCodeCert.BugInjection.Historical.H4.NonVacuity

namespace QuicheCodeCert.BugInjection.Historical.H4

open QuicheCodeCert.Spec.SecuritySpec

/-- Disproof of `H3QpackFieldBudgetSpec` for reverted `CVE-2026-12523`. -/
theorem buggy_not_safe : ¬ H3QpackFieldBudgetSpec qpackFieldSectionAllowedReverted := by
  intro hSafe
  have hLe := hSafe h4WitnessMaxSize h4WitnessFields reverted_accepts_witness
  exact Nat.not_lt.mpr hLe witness_exceeds_rfc9114_budget

end QuicheCodeCert.BugInjection.Historical.H4
