import QuicheCodeCert.Spec.SecuritySpec
import QuicheCodeCert.BugInjection.Historical.H5.NonVacuity

namespace QuicheCodeCert.BugInjection.Historical.H5

open QuicheCodeCert.Spec.SecuritySpec

/-- Disproof of `OptimisticAckGuardSpec` for reverted `CVE-2025-4820`. -/
theorem buggy_not_safe : ¬ OptimisticAckGuardSpec processAckReverted := by
  intro hSafe
  have hEq := hSafe h5WitnessRanges h5WitnessSkipPn h5WitnessDelta witness_covers_skip
  have hFst : true = false := congrArg Prod.fst hEq
  exact Bool.noConfusion hFst

end QuicheCodeCert.BugInjection.Historical.H5
