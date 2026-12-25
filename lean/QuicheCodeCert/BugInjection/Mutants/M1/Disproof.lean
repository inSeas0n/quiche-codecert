import QuicheCodeCert.Spec.SecuritySpec
import QuicheCodeCert.BugInjection.Mutants.M1.NonVacuity

namespace QuicheCodeCert.BugInjection.Mutants.M1

open QuicheCodeCert.Spec.SecuritySpec

/-- Disproof of `ActiveCidLimitSpec` for mutant `M1` (`quiche/src/cid.rs`). -/
theorem buggy_not_safe : ¬ ActiveCidLimitSpec activeCidInsertReverted := by
  intro hSafe
  have hRes := hSafe m1ActiveCids m1CidLimit (Nat.le_refl 2) (Nat.le_refl 2)
  exact Bool.noConfusion (hRes.2 (Nat.le_refl 2))

end QuicheCodeCert.BugInjection.Mutants.M1
