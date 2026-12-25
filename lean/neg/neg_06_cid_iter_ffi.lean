import QuicheCodeCert.BugInjection.Historical.H6.Witness
open QuicheCodeCert.BugInjection.Historical.H6
-- Must fail: reverted H6 FFI iterator observes use-after-free (true = false is false).
theorem neg_06_false : h6AfterNext.uafObserved = false := by
  decide
