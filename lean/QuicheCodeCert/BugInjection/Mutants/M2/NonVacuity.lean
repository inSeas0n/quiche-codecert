import QuicheCodeCert.BugInjection.Mutants.M2.Witness

namespace QuicheCodeCert.BugInjection.Mutants.M2

open QuicheCodeCert.Spec.H3QpackBudget

theorem clean_rejects_oversized_headers_frame :
    h3HeadersFrameLenAllowed m2DeclaredLen m2MaxFieldSection = false := by decide

theorem reverted_accepts_oversized_headers_frame :
    h3HeadersFrameLenReverted m2DeclaredLen m2MaxFieldSection = true := rfl

theorem witness_exceeds_early_cap :
    m2MaxFieldSection + m2MaxFieldSection / 2 < m2DeclaredLen := by decide

end QuicheCodeCert.BugInjection.Mutants.M2
