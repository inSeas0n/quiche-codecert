import QuicheCodeCert.Spec.SecuritySpec
import QuicheCodeCert.BugInjection.Mutants.M2.NonVacuity

namespace QuicheCodeCert.BugInjection.Mutants.M2

open QuicheCodeCert.Spec.SecuritySpec

/-- Disproof of `H3HeadersEarlyLimitSpec` for mutant `M2` (`quiche/src/h3/stream.rs`). -/
theorem buggy_not_safe : ¬ H3HeadersEarlyLimitSpec h3HeadersFrameLenReverted := by
  intro hSafe
  have hLe := hSafe m2DeclaredLen m2MaxFieldSection reverted_accepts_oversized_headers_frame
  exact Nat.not_lt.mpr hLe witness_exceeds_early_cap

end QuicheCodeCert.BugInjection.Mutants.M2
