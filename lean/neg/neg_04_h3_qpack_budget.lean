import QuicheCodeCert.BugInjection.Historical.H4.Witness
open QuicheCodeCert.Spec.H3QpackBudget
open QuicheCodeCert.BugInjection.Historical.H4
-- Must fail: clean RFC 9114 tracker rejects 10x("hello","world") at maxSize=100.
theorem neg_04_false : qpackFieldSectionAllowed h4WitnessMaxSize h4WitnessFields = true := by
  decide
