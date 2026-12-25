import QuicheCodeCert.BugInjection.Historical.H3.Witness
open QuicheCodeCert.BugInjection.Historical.H3
-- Must fail: reverted H3 PendingDgramBuffer overflows cap (3 <= 2 is false).
theorem neg_03_false : h3Step3.buffered ≤ h3Step3.cap := by
  decide
