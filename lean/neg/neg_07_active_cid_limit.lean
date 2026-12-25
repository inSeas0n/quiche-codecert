import QuicheCodeCert.BugInjection.Mutants.M1.Witness
open QuicheCodeCert.Spec.QuicCidLifecycle
open QuicheCodeCert.BugInjection.Mutants.M1
-- Must fail: clean activeCidInsertCheck rejects insertion at active_cid_limit=2.
theorem neg_07_false : (activeCidInsertCheck m1ActiveCids m1CidLimit).1 = true := by
  decide
