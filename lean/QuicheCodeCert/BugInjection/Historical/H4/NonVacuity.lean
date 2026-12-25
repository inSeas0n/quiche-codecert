import QuicheCodeCert.BugInjection.Historical.H4.Witness

namespace QuicheCodeCert.BugInjection.Historical.H4

open QuicheCodeCert.Spec.H3QpackBudget

theorem clean_rejects_witness :
    qpackFieldSectionAllowed h4WitnessMaxSize h4WitnessFields = false := rfl

theorem reverted_accepts_witness :
    qpackFieldSectionAllowedReverted h4WitnessMaxSize h4WitnessFields = true := rfl

theorem witness_exceeds_rfc9114_budget :
    h4WitnessMaxSize < rfc9114FieldListSize h4WitnessFields := by decide

end QuicheCodeCert.BugInjection.Historical.H4
