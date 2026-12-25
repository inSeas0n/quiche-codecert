import QuicheCodeCert.BugInjection.Historical.H2.Witness
open QuicheCodeCert.BugInjection.Historical.H2
-- Must fail: reverted H2 path event queue overflows evMax (3 <= 2 is false).
theorem neg_02_false : h2Step3.evLen ≤ h2Step3.evMax := by
  decide
